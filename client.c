#include "client.h"
#include <stdio.h>
#include <string.h>

// ============================================================
// CHACHA20 — mirrors kernel implementation
// ============================================================
typedef unsigned int U32;

static void QR(U32* a, U32* b, U32* c, U32* d) {
    *a += *b; *d ^= *a; *d = (*d << 16) | (*d >> 16);
    *c += *d; *b ^= *c; *b = (*b << 12) | (*b >> 20);
    *a += *b; *d ^= *a; *d = (*d << 8)  | (*d >> 24);
    *c += *d; *b ^= *c; *b = (*b << 7)  | (*b >> 25);
}

static void chacha20_block(U32 out[16], const U32 k[8], U32 ct, const U32 n[3]) {
    U32 x[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7],
        ct, n[0], n[1], n[2]
    };
    memcpy(out, x, 64);
    for (int i = 0; i < 10; i++) {
        QR(&x[0],&x[4],&x[8],&x[12]); QR(&x[1],&x[5],&x[9],&x[13]);
        QR(&x[2],&x[6],&x[10],&x[14]); QR(&x[3],&x[7],&x[11],&x[15]);
        QR(&x[0],&x[5],&x[10],&x[15]); QR(&x[1],&x[6],&x[11],&x[12]);
        QR(&x[2],&x[7],&x[8],&x[13]); QR(&x[3],&x[4],&x[9],&x[14]);
    }
    for (int i = 0; i < 16; i++) out[i] += x[i];
}

static void chacha20_xor(uint8_t* dst, const uint8_t* src, uint32_t len,
                         const uint8_t key[32], U32 initial_ct, const uint8_t nc[12]) {
    U32 k[8]; memcpy(k, key, 32);
    U32 n[3]; memcpy(n, nc, 12);
    U32 blk[16]; U32 ct = initial_ct;
    while (len > 0) {
        chacha20_block(blk, k, ct++, n);
        uint32_t chunk = len > 64 ? 64 : len;
        for (uint32_t i = 0; i < chunk; i++)
            dst[i] = src[i] ^ ((uint8_t*)blk)[i];
        dst += chunk; src += chunk; len -= chunk;
    }
}

// ============================================================
// IOCTL DISPATCH
// ============================================================
static bool send_command(VGK_CLIENT* ctx, SC* req, SC* resp) {
    // Build request nonce
    uint8_t nc_req[12] = {0};
    int32_t ctr_req = InterlockedIncrement(&ctx->nonce_ctr);
    memcpy(nc_req, &ctx->sc, 8);
    memcpy(nc_req + 8, &ctr_req, 4);

    // Encrypt request in-place
    chacha20_xor((uint8_t*)req, (uint8_t*)req, sizeof(SC),
                 ctx->key, 0, nc_req);

    // Send via IOCTL
    DWORD bytes_returned = 0;
    BOOL ok = DeviceIoControl(
        ctx->device,
        ctx->magic_ioctl,
        req, sizeof(SC),
        NULL, 0,
        &bytes_returned,
        NULL
    );
    if (!ok) return false;

    // Poll response — driver writes back to same buffer region
    // In a real client this would be a shared memory read
    // Here we re-read via a second IOCTL or shared mapping
    // Minimal example: response is in the kernel's g_C buffer
    // Userland must map the physical address in BH.CBP to read it
    // See docs/architecture.md for full shared memory setup
    (void)resp; // placeholder — see architecture.md
    return true;
}

// ============================================================
// PUBLIC API
// ============================================================
bool vgk_init(VGK_CLIENT* ctx, const wchar_t* device_path, uint64_t bh_phys_addr) {
    if (!ctx || !device_path) return false;
    memset(ctx, 0, sizeof(VGK_CLIENT));

    ctx->device = CreateFileW(
        device_path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (ctx->device == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[vgk] CreateFileW failed: %lu\n", GetLastError());
        return false;
    }

    // Map BH physical address to read session key and ChaCha20 key
    // Requires a physical memory accessor (e.g. \Device\PhysicalMemory or own driver)
    // For simplicity: caller passes BH fields directly after bootstrapping
    // Real implementation: map bh_phys_addr, read BH, derive magic_ioctl
    // ctx->magic_ioctl = (uint32_t)(BH.SK & 0xFFFFFFFF) ^ 0xCAFEBABE;
    // memcpy(ctx->key, BH.Key, 32);
    // ctx->sc = BH.SC;
    (void)bh_phys_addr;

    return true;
}

bool vgk_read(VGK_CLIENT* ctx, uint64_t pa, void* buf, uint32_t sz) {
    if (!ctx || !buf || sz == 0 || sz > CSZ) return false;
    SC req = {0};
    req.Cmd = CMD_R;
    req.PA  = pa;
    req.Sz  = sz;
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    memcpy(buf, resp.D, sz);
    return resp.St == 0;
}

bool vgk_write(VGK_CLIENT* ctx, uint64_t pa, const void* buf, uint32_t sz) {
    if (!ctx || !buf || sz == 0 || sz > CSZ) return false;
    SC req = {0};
    req.Cmd = CMD_W;
    req.PA  = pa;
    req.Sz  = sz;
    memcpy((void*)req.D, buf, sz);
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    return resp.St == 0;
}

bool vgk_read_cr3(VGK_CLIENT* ctx, uint64_t* cr3_out) {
    if (!ctx || !cr3_out) return false;
    SC req = {0}; req.Cmd = CMD_C;
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    *cr3_out = resp.Cr3;
    return resp.St == 0;
}

bool vgk_dkom_hide(VGK_CLIENT* ctx, uint32_t pid) {
    if (!ctx) return false;
    SC req = {0}; req.Cmd = CMD_DKOM;
    memcpy((void*)req.D, &pid, 4);
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    return resp.St == 0;
}

bool vgk_dkom_restore(VGK_CLIENT* ctx, uint32_t pid) {
    if (!ctx) return false;
    SC req = {0}; req.Cmd = CMD_UNDKOM;
    memcpy((void*)req.D, &pid, 4);
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    return resp.St == 0;
}

bool vgk_etw_disable(VGK_CLIENT* ctx) {
    if (!ctx) return false;
    SC req = {0}; req.Cmd = CMD_ETW_DISABLE;
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    return resp.St == 0;
}

bool vgk_integ_check(VGK_CLIENT* ctx, bool* ok_out) {
    if (!ctx || !ok_out) return false;
    SC req = {0}; req.Cmd = CMD_INTEG_CHECK;
    SC resp = {0};
    if (!send_command(ctx, &req, &resp)) return false;
    *ok_out = resp.D[0] != 0;
    return resp.St == 0;
}

void vgk_cleanup(VGK_CLIENT* ctx) {
    if (!ctx) return;
    if (ctx->device && ctx->device != INVALID_HANDLE_VALUE) {
        CloseHandle(ctx->device);
        ctx->device = INVALID_HANDLE_VALUE;
    }
    SecureZeroMemory(ctx->key, 32);
}
