#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>

// ============================================================
// USERLAND CLIENT — mirrors kernel structs, owns IOCTL channel
// ============================================================

#define CSZ 4096

#define CMD_R           0x01
#define CMD_W           0x02
#define CMD_C           0x03
#define CMD_DKOM        0x10
#define CMD_UNDKOM      0x11
#define CMD_INTEG_CHECK 0x15
#define CMD_ETW_DISABLE 0x20

typedef struct {
    uint64_t SK, SN, TS, N;
    uint32_t CS;
    wchar_t  CN[48];
} HT;

typedef struct {
    uint64_t         CBP, CBS;
    HT               T;
    volatile uint32_t R;
    uint8_t          Key[32];
    uint64_t         SK, SC;
    uint32_t         AllocTag;
} BH;

typedef struct {
    volatile uint32_t Cmd, St;
    volatile uint64_t PA;
    volatile uint32_t Sz;
    volatile uint64_t Cr3;
    volatile uint8_t  D[CSZ];
} SC;

// Client context — one per session
typedef struct {
    HANDLE   device;        // Handle to target device (MouClass or similar)
    uint32_t magic_ioctl;   // Derived from session key
    uint8_t  key[32];       // ChaCha20 session key
    uint64_t sc;            // Nonce base
    int32_t  nonce_ctr;     // Incremented per command
} VGK_CLIENT;

// Initialize client — finds device, reads BH from shared memory
// Returns true on success
bool vgk_init(VGK_CLIENT* ctx, const wchar_t* device_path, uint64_t bh_phys_addr);

// Physical memory read
bool vgk_read(VGK_CLIENT* ctx, uint64_t pa, void* buf, uint32_t sz);

// Physical memory write
bool vgk_write(VGK_CLIENT* ctx, uint64_t pa, const void* buf, uint32_t sz);

// Read CR3 of current process from kernel
bool vgk_read_cr3(VGK_CLIENT* ctx, uint64_t* cr3_out);

// Hide process by PID
bool vgk_dkom_hide(VGK_CLIENT* ctx, uint32_t pid);

// Restore hidden process
bool vgk_dkom_restore(VGK_CLIENT* ctx, uint32_t pid);

// Suppress ETW providers
bool vgk_etw_disable(VGK_CLIENT* ctx);

// Integrity check — returns driver watchdog status
bool vgk_integ_check(VGK_CLIENT* ctx, bool* ok_out);

// Cleanup
void vgk_cleanup(VGK_CLIENT* ctx);
