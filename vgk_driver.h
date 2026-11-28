#pragma once

// ============================================================
// SHARED DEFINITIONS — kernel and userland both include this
// ============================================================

#define CSZ 4096

#define CMD_R           0x01
#define CMD_W           0x02
#define CMD_C           0x03
#define CMD_DKOM        0x10
#define CMD_UNDKOM      0x11
#define CMD_INTEG_CHECK 0x15
#define CMD_ETW_DISABLE 0x20

// Session handshake token — written to shared memory at driver init
// Userland reads this to derive the magic IOCTL code
typedef struct _HT {
    unsigned __int64 SK;        // Session key
    unsigned __int64 SN;        // Session nonce
    unsigned __int64 TS;        // Timestamp (100ns intervals)
    unsigned __int64 N;         // Additional entropy
    unsigned int     CS;        // Checksum
    wchar_t          CN[48];    // Channel name (unused, padding)
} HT;

// Bridge header — lives in NonPagedPool, physical address shared via HT
typedef struct _BH {
    unsigned __int64 CBP;       // Command buffer physical address
    unsigned __int64 CBS;       // Command buffer size
    HT               T;         // Token for userland handshake
    volatile unsigned int R;    // Running flag
    unsigned char    Key[32];   // ChaCha20 key
    unsigned __int64 SK;        // Session key copy
    unsigned __int64 SC;        // Session counter (nonce base)
    unsigned int     AllocTag;  // Pool tag used for this allocation
} BH;

// Command/response buffer — contiguous physical memory, CSZ bytes
typedef struct _SC {
    volatile unsigned int     Cmd;     // Command code (CMD_*)
    volatile unsigned int     St;      // Status (0 = success, NTSTATUS on error)
    volatile unsigned __int64 PA;      // Physical address (CMD_R / CMD_W)
    volatile unsigned int     Sz;      // Size in bytes
    volatile unsigned __int64 Cr3;    // CR3 value (CMD_C response)
    volatile unsigned char    D[CSZ]; // Data payload
} SC;
