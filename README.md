# hollow-vgk
Kernel-mode Vanguard research driver — DKOM, ETW suppression, encrypted IOCTL channel
# vgk-driver

> ⚠️ **EDUCATIONAL PURPOSE ONLY**
> This project is a **kernel-mode driver research framework** designed for studying Windows internals, anti-cheat architecture, and low-level system security. It is **NOT** a plug-and-play game cheat. Running unsigned kernel code on production systems carries significant risk including BSOD, data loss, and account bans. Use only in isolated test environments with test accounts. The authors assume no liability for misuse.

## What This Is

A hardened kernel driver framework implementing:

-   Physical memory R/W via `MmMapIoSpace` (cache-aware)
-   Real DKOM process hiding (`ActiveProcessLinks` unlink/relink with EPROCESS stash)
-   ETW telemetry suppression (runtime `EtwRegisterProvider` write-path trace)
-   MouClass inline hook (absolute 14-byte JMP, SMP-safe two-phase install)
-   ChaCha20 encrypted IOCTL channel (unique nonce per direction)
-   Runtime offset resolution (list traversal validation)
-   Rotating pool tags (6-tag round-robin)
-   x64 length disassembler (ModRM/SIB/prefix full decode, no external deps)

## What This Is NOT

-   ❌ Not an automatic Vanguard/EAC/BattlEye bypass
-   ❌ Not a ready-to-use game cheat
-   ❌ Not maintained against live anti-cheat updates
-   ❌ Not safe for production machines or main accounts

Offsets, signatures, and hook targets are **placeholders**. You must reverse-engineer your target Windows build and update them yourself.

## Prerequisites

| Tool | Version | Notes |
| :--- | :--- | :--- |
| Visual Studio 2022 | Latest | "Desktop development with C++" workload |
| Windows Driver Kit | 10.0.26100+ | Match your target Windows build |
| Windows SDK | Matching WDK | Required for kernel headers |
| Test Machine | VM or dedicated box | **Never test on production** |

## Build

```bat
:: Open "x64 Native Tools Command Prompt for VS 2022"
cd driver
msbuild vgk_driver.vcxproj /p:Configuration=Release /p:Platform=x64
