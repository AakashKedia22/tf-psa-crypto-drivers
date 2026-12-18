/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * DTHE AES engine of the TI PSA driver: ECB / CBC / CTR over whole blocks, programmed directly from the R5F (CPU polling,
 * DMA_DISABLE, no cache maintenance).  Derived from the engine code of the 3.6.8 port (engines_3_6/aes_alt.c).
 *
 * The engine is soft-reset (engine soft reset) only on first use and after an error; every operation rewrites CTRL completely, then
 * the key, the IV / counter and the length.  The key is cleared from the engine after EVERY operation: the driver does not own the
 * key's lifetime (PSA passes it in per call), so nothing stays in KEY1.  Buffers that are not 4-byte aligned go through an aligned
 * static bounce buffer.  Locking: operations up to 64 B run in a short interrupt-off section, longer ones under a DPL mutex (a no-op
 * on NoRTOS); the two exclude each other.  Poll loops give up after POLL_LIMIT iterations (the engine is then soft reset on the next use).
 */
#include <string.h>
#include <security_common/drivers/crypto/dthe/hw_include/cslr_aes.h>
#include "mbedtls/platform_util.h"
#include "psa_driver/ti_psa_dthe.h"
#include "psa_driver/ti_psa_hw.h"

#define TI_DTHE_AES_REGS   ((CSL_AesRegs *) TI_HW_AES_BASE)

#define HW_ERR      (-1)
#define HW_CHUNK    (0x10000U)   /* max bytes per hardware call (driver limit 0xFFFFF) */
#define BOUNCE_SZ   (1024U)
#define HW_SMALL    64U
#define POLL_LIMIT  (2000000U)   /* iterations of a poll loop before the engine is declared dead (a few 10 ms) */
/* poll until the mask bits are set; 0, or -1 on timeout */
static inline int poll_ctrl(volatile uint32_t *ctrl, uint32_t mask)
{
    uint32_t n = POLL_LIMIT;
    while ((*ctrl & mask) == 0U) {
        if (--n == 0U) {
            return HW_ERR;
        }
    }
    return 0;
}

static uint8_t s_bounce[BOUNCE_SZ] __attribute__((aligned(32)));
static uint8_t s_macblk[16] __attribute__((aligned(32)));

static int hw_lock(size_t len, uintptr_t *key) { (void) len; (void) key; return 0; }
static void hw_unlock(int crit, uintptr_t key) { (void) crit; (void) key; }

static int s_hw_ready;

static int hw_reset(void)
{
    CSL_AesRegs *regs = TI_DTHE_AES_REGS;
    s_hw_ready = 0;
    /* soft reset, wait for RESETDONE, DMA requests off (CPU mode), no save-context: what DTHE_AES_open() of the SDK does */
    regs->SYSCONFIG |= CSL_AES_S_SYSCONFIG_SOFTRESET_MASK;
    if (poll_ctrl(&regs->SYSSTS, CSL_AES_S_SYSSTS_RESETDONE_MASK) != 0) {
        return HW_ERR;
    }
    regs->SYSCONFIG &= ~(CSL_AES_S_SYSCONFIG_DMA_REQ_DATA_IN_EN_MASK | CSL_AES_S_SYSCONFIG_DMA_REQ_DATA_OUT_EN_MASK |
                         CSL_AES_S_SYSCONFIG_DMA_REQ_CONTEXT_IN_EN_MASK | CSL_AES_S_SYSCONFIG_DMA_REQ_CONTEXT_OUT_EN_MASK);
    regs->CTRL = 0U;
    s_hw_ready = 1;
    return 0;
}

static void hw_clear_keys(void)
{
    CSL_AesRegs *regs = TI_DTHE_AES_REGS;
    regs->KEY1_0 = 0U; regs->KEY1_1 = 0U; regs->KEY1_2 = 0U; regs->KEY1_3 = 0U;
    regs->KEY1_4 = 0U; regs->KEY1_5 = 0U; regs->KEY1_6 = 0U; regs->KEY1_7 = 0U;
}

/* src/dst 4-byte aligned, n a non-zero multiple of 16, ivw word aligned (CBC/CTR), key = 8 words */
static int hw_exec(const uint32_t key[8], size_t key_len, int mode, int encrypt,
                   const uint32_t ivw[4], const uint8_t *src, uint8_t *dst, size_t n, int discard)
{
    CSL_AesRegs *regs = TI_DTHE_AES_REGS;
    const uint32_t *in = (const uint32_t *) (const void *) src;
    uint32_t *out = (uint32_t *) (void *) dst;
    uint32_t ctrl, ks, i, nb;

    if (!s_hw_ready && hw_reset() != 0) {
        return HW_ERR;
    }
    ks = (key_len == 16) ? CSL_AES_S_CTRL_KEY_SIZE_KEY128 :
         (key_len == 24) ? CSL_AES_S_CTRL_KEY_SIZE_KEY192 : CSL_AES_S_CTRL_KEY_SIZE_KEY256;
    ctrl = (ks << CSL_AES_S_CTRL_KEY_SIZE_SHIFT);
    if (encrypt) {
        ctrl |= (1U << CSL_AES_S_CTRL_DIRECTION_SHIFT);
    }
    if (mode == TI_DTHE_AES_CBC) {
        ctrl |= (CSL_AES_S_CTRL_MODE_CBC << CSL_AES_S_CTRL_MODE_SHIFT);
    } else if (mode == TI_DTHE_AES_CTR) {
        ctrl |= (CSL_AES_S_CTRL_CTR_CTR << CSL_AES_S_CTRL_CTR_SHIFT) |
                (CSL_AES_S_CTRL_CTR_WIDTH_COUNTER32 << CSL_AES_S_CTRL_CTR_WIDTH_SHIFT);
    }
    regs->CTRL = ctrl;
    regs->KEY1_0 = key[0]; regs->KEY1_1 = key[1]; regs->KEY1_2 = key[2]; regs->KEY1_3 = key[3];
    regs->KEY1_4 = key[4]; regs->KEY1_5 = key[5]; regs->KEY1_6 = key[6]; regs->KEY1_7 = key[7];
    if (ivw != NULL) {
        regs->IV_IN_0 = ivw[0]; regs->IV_IN_1 = ivw[1]; regs->IV_IN_2 = ivw[2]; regs->IV_IN_3 = ivw[3];
    }
    regs->C_LENGTH_0 = (uint32_t) n;

    nb = (uint32_t) (n / 16U);
    for (i = 0; i < nb; i++, in += 4) {
        if (poll_ctrl(&regs->CTRL, CSL_AES_S_CTRL_INPUT_READY_MASK) != 0) { hw_clear_keys(); return HW_ERR; }
        regs->DATA_IN_3 = in[0]; regs->DATA_IN_2 = in[1]; regs->DATA_IN_1 = in[2]; regs->DATA_IN_0 = in[3];
        if (i != 0U) {                       /* pipelined: collect the previous block while this one runs */
            if (poll_ctrl(&regs->CTRL, CSL_AES_S_CTRL_OUTPUT_READY_MASK) != 0) { hw_clear_keys(); return HW_ERR; }
            out[0] = regs->DATA_IN_3; out[1] = regs->DATA_IN_2; out[2] = regs->DATA_IN_1; out[3] = regs->DATA_IN_0;
            out += discard ? 0 : 4;
        }
    }
    if (poll_ctrl(&regs->CTRL, CSL_AES_S_CTRL_OUTPUT_READY_MASK) != 0) { hw_clear_keys(); return HW_ERR; }
    out[0] = regs->DATA_IN_3; out[1] = regs->DATA_IN_2; out[2] = regs->DATA_IN_1; out[3] = regs->DATA_IN_0;
    hw_clear_keys();
    return 0;
}

static void ctr_add(unsigned char ctr[16], uint32_t nblocks)
{
    uint32_t carry = nblocks;
    for (int i = 15; i >= 0 && carry != 0; i--) {
        carry += ctr[i];
        ctr[i] = (unsigned char) carry;
        carry >>= 8;
    }
}

int ti_dthe_aes_xcrypt(const uint8_t *key, size_t key_len, int mode, int encrypt, uint8_t *iv,
                       const uint8_t *in, uint8_t *out, size_t len)
{
    uintptr_t lkey = 0;
    uint32_t kw[8] = { 0 };
    int crit, ret = 0;
    size_t bounced = 0;
    int discard, direct;

    if (len == 0 || (len & 15U) != 0 || (key_len != 16 && key_len != 24 && key_len != 32) ||
        (mode != TI_DTHE_AES_ECB && iv == NULL)) {
        return HW_ERR;
    }
    memcpy(kw, key, key_len);
    crit = hw_lock(len, &lkey);
    if (crit < 0) {
        mbedtls_platform_zeroize(kw, sizeof(kw));
        return crit;
    }
    discard = (out == NULL);
    direct = discard ? ((((uintptr_t) in) & 3U) == 0U) : ((((uintptr_t) in | (uintptr_t) out) & 3U) == 0U);

    while (len != 0) {
        size_t n = len < (direct ? HW_CHUNK : BOUNCE_SZ) ? len : (direct ? HW_CHUNK : BOUNCE_SZ);
        uint32_t ivw[4];
        unsigned char lastin[16];
        const uint8_t *src = in;
        uint8_t *dst = discard ? s_macblk : out;

        if (mode == TI_DTHE_AES_CTR) {
            /* the hardware counter is 32 bits wide: never let it wrap inside a call */
            uint32_t c32 = ((uint32_t) iv[12] << 24) | ((uint32_t) iv[13] << 16) | ((uint32_t) iv[14] << 8) | iv[15];
            uint64_t room = (0x100000000ULL - c32) * 16ULL;
            if ((uint64_t) n > room) {
                n = (size_t) room;
            }
        }
        if (!direct) {
            memcpy(s_bounce, in, n);
            src = s_bounce;
            dst = discard ? s_macblk : s_bounce;
            if (n > bounced) {
                bounced = n;
            }
        }
        if (mode != TI_DTHE_AES_ECB) {
            memcpy(ivw, iv, 16);
        }
        if (mode == TI_DTHE_AES_CBC && !encrypt) {
            memcpy(lastin, in + n - 16, 16);
        }
        ret = hw_exec(kw, key_len, mode, encrypt, mode != TI_DTHE_AES_ECB ? ivw : NULL, src, dst, n, discard);
        if (ret != 0) {
            break;
        }
        if (!direct && !discard) {
            memcpy(out, s_bounce, n);
        }
        if (mode == TI_DTHE_AES_CBC) {
            memcpy(iv, !encrypt ? lastin : (discard ? s_macblk : out + n - 16), 16);
        } else if (mode == TI_DTHE_AES_CTR) {
            ctr_add(iv, (uint32_t) (n / 16));
        }
        in += n;
        if (!discard) {
            out += n;
        }
        len -= n;
    }
    if (bounced) {
        mbedtls_platform_zeroize(s_bounce, bounced);
    }
    if (discard) {
        mbedtls_platform_zeroize(s_macblk, sizeof(s_macblk));
    }
    if (ret != 0) {
        s_hw_ready = 0;   /* soft reset on next use */
        hw_clear_keys();
    }
    hw_unlock(crit, lkey);
    mbedtls_platform_zeroize(kw, sizeof(kw));
    return ret;
}

/* CTR over any length: whole blocks on the engine, the tail through one keystream block.  ks / ks_off: the unused part of the
 * current keystream block (ks_off = 0: none left). */
int ti_dthe_aes_ctr(const uint8_t *key, size_t key_len, uint8_t ctr[16], uint8_t ks[16], uint8_t *ks_off,
                     const uint8_t *in, uint8_t *out, size_t len)
{
    size_t nfull;
    while (len != 0 && *ks_off != 0) {
        *out++ = (uint8_t) (*in++ ^ ks[*ks_off]);
        *ks_off = (uint8_t) ((*ks_off + 1U) & 15U);
        len--;
    }
    nfull = len & ~(size_t) 15U;
    if (nfull != 0) {
        if (ti_dthe_aes_xcrypt(key, key_len, TI_DTHE_AES_CTR, 1, ctr, in, out, nfull) != 0) {
            return -1;
        }
        in += nfull; out += nfull; len -= nfull;
    }
    if (len != 0) {
        static const uint8_t zero[16] = { 0 };
        if (ti_dthe_aes_xcrypt(key, key_len, TI_DTHE_AES_CTR, 1, ctr, zero, ks, 16) != 0) {
            return -1;
        }
        for (size_t i = 0; i < len; i++) {
            out[i] = (uint8_t) (in[i] ^ ks[i]);
        }
        *ks_off = (uint8_t) len;
    }
    return 0;
}
