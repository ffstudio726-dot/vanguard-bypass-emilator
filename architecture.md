# Architecture

## Overview

```
┌─────────────────────────────────────────────┐
│                  USERLAND                   │
│                                             │
│   client.c                                  │
│   ├── vgk_init()   → open device handle    │
│   ├── vgk_read()   → CMD_R via IOCTL       │
│   ├── vgk_write()  → CMD_W via IOCTL       │
│   └── vgk_dkom_*() → CMD_DKOM via IOCTL   │
│                                             │
│   ChaCha20 encrypt request → IOCTL send    │
│   Read g_C shared mem → ChaCha20 decrypt   │
└───────────────┬─────────────────────────────┘
                │ DeviceIoControl (magic IOCTL)
                │
┌───────────────▼─────────────────────────────┐
│                   KERNEL                    │
│                                             │
│  DriverEntry                                │
│  ├── InitBridge()                           │
│  │   ├── MmAllocateContiguousMemory → g_C  │
│  │   ├── ExAllocatePoolWithTag → g_B       │
│  │   └── InitSess() → session key + nonce  │
│  │                                          │
│  ├── ResolveEprocLinksOffset()              │
│  │   └── List traversal validation         │
│  │                                          │
│  ├── InstallInlineHook(MouClass)            │
│  │   ├── CalcStolenBytes() → 14+ bytes     │
│  │   ├── AllocateAndBuildTrampoline()       │
│  │   └── Two-phase SMP-safe JMP install    │
│  │                                          │
│  └── PsCreateSystemThread → Worker()       │
│                                             │
│  Worker (system thread, PASSIVE_LEVEL)      │
│  ├── Poll g_C.Cmd every 50-250ms           │
│  ├── Decrypt request (ChaCha20, nonce N)   │
│  ├── Dispatch command                       │
│  └── Encrypt response (ChaCha20, nonce N+1)│
└─────────────────────────────────────────────┘
```

## Communication Channel

### Session Initialization

1. Driver generates session key (`g_SK`) and nonce base (`g_SC`) from TSC + performance counter entropy
2. Driver allocates contiguous physical memory for command buffer (`g_C`)
3. Physical address stored in `g_B->CBP`, session material in `g_B->T`
4. Userland maps `g_B` physical address (via own accessor) to read session material
5. Magic IOCTL derived: `magic = (g_SK & 0xFFFFFFFF) ^ 0xCAFEBABE`

### Command Flow

```
Userland                          Kernel (InlineHookHandler)
   │                                      │
   │  DeviceIoControl(magic, SC_req)      │
   │─────────────────────────────────────►│
   │                                      │ ExAcquireFastMutex
   │                                      │ RtlCopyMemory → g_C
   │                                      │ ExReleaseFastMutex
   │                                      │
   │                           Worker wakes (delay expired)
   │                                      │
   │                                      │ read g_C → loc
   │                                      │ CC decrypt(loc, nonce_N)
   │                                      │ dispatch command
   │                                      │ CC encrypt(resp, nonce_N+1)
   │                                      │ write g_C ← resp
   │                                      │
   │  Read g_C (shared physical memory)   │
   │◄─────────────────────────────────────│
   │  CC decrypt(resp, nonce_N+1)         │
```

### ChaCha20 Nonce Construction

```
nonce[0:8]  = g_SC (session counter, set at init)
nonce[8:12] = InterlockedIncrement(&g_NonceCounter)

Request  encrypted with nonce_N,   counter=0
Response encrypted with nonce_N+1, counter=0

N and N+1 are different InterlockedIncrement results.
No keystream reuse between directions.
```

## DKOM Implementation

Hidden processes are tracked in a fixed-size stash (`g_HiddenProcs[64]`):

```c
typedef struct _HIDDEN_PROC {
    PEPROCESS  Proc;    // Stashed pointer — holds object reference
    ULONG      Pid;     // Original PID for restore lookup
    PLIST_ENTRY Links;  // Pointer to ActiveProcessLinks entry
    volatile LONG Active;
} HIDDEN_PROC;
```

Hide sequence:
1. `PsLookupProcessByProcessId` — gets EPROCESS, increments refcount
2. Unlink from `ActiveProcessLinks` (SpinLock, DISPATCH_LEVEL)
3. Self-point: `entry->Flink = entry->Blink = entry`
4. Stash `EPROCESS` pointer — refcount held until restore

Restore sequence:
1. Find slot by PID
2. Verify self-linked (hidden state check)
3. Re-insert before System process head (SpinLock, DISPATCH_LEVEL)
4. Release stashed reference via `ObDereferenceObject`

Cleanup (Unload): all hidden processes restored before driver unload.

## Disassembler Coverage

`SafeGetInstrLen` handles ~95% of kernel prologue instructions:

| Category | Opcodes |
|----------|---------|
| Single-byte | NOP, RET, PUSH/POP, CLI/STI, HLT |
| Branches | JMP rel8/rel32, Jcc rel8/rel32, CALL rel32 |
| MOV immediate | B8-BF (imm32/imm64), C6 (imm8), C7 (imm32) |
| ModRM family | 00-03, 08-0B, 10-13, 18-1B, 20-23, 28-2B, 30-33, 38-3B, 84-8E, D0-D3 |
| ALU immediate | 80 (imm8), 81 (imm32), 83 (sign-ext imm8) |
| Unary group | F6 (imm8 for TEST), F7 (imm32 for TEST) |
| Two-byte | 0F 80-8F (Jcc rel32), 0F 40-4F (CMOVcc), 0F B6/B7/BE/BF, 0F AF |
| SHLD/SHRD | 0F A4 (imm8), 0F A5 (CL) |

Returns 0 for unknown opcodes — `CalcStolenBytes` aborts on 0, hook installation returns `STATUS_NOT_SUPPORTED`.

## ETW Suppression

Runtime scan of `EtwRegisterProvider` for write-path instruction:

```
Pattern: 48 89 xx 05 xx xx xx xx
         REX.W  MOV  ModRM(RIP-relative store)  disp32
```

Scan starts at offset 64 (past prologue) to avoid false matches on stack setup. First valid kernel-space candidate is taken as registration table address. 8 entries zeroed at DISPATCH_LEVEL under `__try/__except`.

**Limitation:** heuristic — validated on 22H2 and 23H2. Future builds may require offset adjustment or a different scan strategy.
