/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * DTHE EIP-57T SHA engine of the TI PSA driver, direct register access (CPU polled, no DMA, so no cache maintenance).  Derived from the
 * engine code of the 3.6.8 port (engines_3_6/sha_hw.c).  Every call restores the intermediate digest into IDIGEST, streams the blocks
 * and reads the digest back; padding and the final block stay in the caller.  One block runs in an interrupt-off section, more under a
 * DPL mutex (no-op on NoRTOS); the two exclude each other.
 */
#include <string.h>
#include <security_common/drivers/crypto/dthe/hw_include/cslr_sha.h>
#include "psa_driver/ti_psa_dthe.h"
#include "psa_driver/ti_psa_hw.h"

#define TI_DTHE_SHA_BASE    TI_HW_SHA_BASE
#define HW_ERR              (-1)
#define POLL_LIMIT          (4000000U)
#define SHA_CHUNK           (0x10000U)

/* HASH_MODE: [2:0] algorithm, bit 3 use algorithm constants, bit 4 close hash */
static const uint8_t k_algo[6] = { 0U /*MD5*/, 2U /*SHA1*/, 4U /*SHA224*/, 6U /*SHA256*/, 1U /*SHA384*/, 3U /*SHA512*/ };

static int s_inited;

static int hw_lock(size_t nblocks, uintptr_t *key) { (void) nblocks; (void) key; return 0; }
static void hw_unlock(int crit, uintptr_t key) { (void) crit; (void) key; }

static inline int poll_irq(const volatile uint32_t *irq, uint32_t mask)
{
    uint32_t n = POLL_LIMIT;
    while ((*irq & mask) == 0U) {
        if (--n == 0U) {
            return HW_ERR;
        }
    }
    return 0;
}

static inline uint32_t load_word(const uint8_t *p)
{
    if ((((uintptr_t) p) & 3U) == 0U) {
        return *(const uint32_t *) (const void *) p;
    }
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

int ti_dthe_sha_blocks(int alg, uint32_t *state, const uint8_t *data, size_t nblocks)
{
    CSL_EIP57T_SHARegs *r = (CSL_EIP57T_SHARegs *) TI_DTHE_SHA_BASE;
    const int big = (alg == TI_DTHE_SHA_SHA384 || alg == TI_DTHE_SHA_SHA512);
    const size_t bwords = big ? 32U : 16U;
    uintptr_t lkey = 0;
    int crit, ret = 0;
    uint32_t st[16];
    unsigned nst, i;

    if (nblocks == 0) {
        return 0;
    }
    nst = (alg == TI_DTHE_SHA_MD5) ? 4U : (alg == TI_DTHE_SHA_SHA1) ? 5U : big ? 16U : 8U;
    crit = hw_lock(nblocks, &lkey);
    if (crit < 0) {
        return crit;
    }
    if (!s_inited) {
        r->SYSCONFIG &= ~((1U << 2) | (1U << 3));   /* interrupts and DMA requests off */
        s_inited = 1;
    }
    for (i = 0; i < nst; i++) { st[i] = state[i]; }

    while (nblocks != 0 && ret == 0) {
        size_t nb = nblocks, b, w;
        if (nb * bwords * 4U > SHA_CHUNK) {
            nb = SHA_CHUNK / (bwords * 4U);
        }
        if (!big) {
            r->HASH_MODE = k_algo[alg];
            for (i = 0; i < nst; i++) { r->IDIGEST[i] = st[i]; }
            r->LENGTH = (uint32_t) (nb * bwords * 4U);
        } else {
            r->HASH_MODE = k_algo[alg];     /* (HASH512_MODE aliases HASH_MODE: do not write it) */
            for (i = 0; i < nst; i++) { r->HASH512_IDIGEST[i] = st[i]; }
            r->HASH512_LENGTH = (uint32_t) (nb * bwords * 4U);
        }
        for (b = 0; b < nb; b++) {
            volatile uint32_t *din = (volatile uint32_t *) (void *) &r->DATA_IN[0];
            if (poll_irq(&r->IRQSTATUS, 1U << 1) != 0) {   /* input ready */
                ret = HW_ERR;
                break;
            }
            for (w = 0; w < bwords; w++) {
                din[w] = load_word(data + 4U * w);
            }
            data += bwords * 4U;
        }
        if (ret == 0 && poll_irq(&r->IRQSTATUS, 1U << 0) != 0) {   /* digest ready */
            ret = HW_ERR;
        }
        if (ret != 0) {
            break;
        }
        for (i = 0; i < nst; i++) { st[i] = big ? r->HASH512_IDIGEST[i] : r->IDIGEST[i]; }
        nblocks -= nb;
    }
    if (ret == 0) {
        for (i = 0; i < nst; i++) { state[i] = st[i]; }
    }
    memset(st, 0, sizeof(st));
    hw_unlock(crit, lkey);
    return ret;
}
