/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * Shared access to the AM263Px PKA (EIP-29T2) for the RSA and EC engine files: one SDK handle (opened once: clock + firmware load; needs the
 * PKA firewall opened to R5FSS0_0) and one DPL mutex that serialises every operation and its operand buffers.  Derived from
 * engines_3_6/pka_hw.c.  Compiled only with TI_PSA_HAVE_R5F_PKA_RNG (ti_psa_driver_config.h).
 *
 * AsymCrypt_open() runs RNG_setup(gRngHandle) in the PKA driver for the R5F: the open is done with the TRNG lock held and gRngHandle set
 * (lock order: PKA mutex, then TRNG mutex; the TRNG side never takes the PKA mutex).  No operation of this driver uses the
 * engine's own TRNG based nonce / key generation: nonces and keys come from the PSA generator or from RFC 6979.
 */
#include "psa_driver/ti_psa_pka.h"

#if TI_PSA_HAVE_R5F_PKA_RNG
#include <string.h>
#include <security_common/drivers/crypto/pka/pka.h>
#include <security_common/drivers/crypto/pka/hw_include/cslr_eip_29t2_ram.h>
#include "trng_hw.h"
#include "psa_driver/ti_psa_hw.h"

#define TI_PKA_BASE         TI_HW_PKA_BASE
#define TI_DTHE_CA_BASE     (0xCE000810U)
#define PKA_RAM_WORDS       (1024U)     /* PKA_RAM_SIZE_WORDS of the SDK driver */

_Static_assert(sizeof(mbedtls_mpi_uint) == 4, "PKA bigint format needs 32-bit limbs");

static PKA_Attrs s_pka_attrs = {
    .caBaseAddr  = TI_DTHE_CA_BASE,
    .pkaBaseAddr = TI_PKA_BASE,
    .isOpen      = 0U,
};
/* weak: an application with its own PKA setup overrides them */
__attribute__((weak)) PKA_Config gPkaConfig[1] = { { &s_pka_attrs } };
__attribute__((weak)) uint32_t gPkaConfigNum = 1U;

AsymCrypt_Handle ti_pka_handle;

int ti_pka_lock(void) { return 0; }
void ti_pka_unlock(void) { }

int ti_pka_open_locked(void)
{
    if (ti_pka_handle == NULL) {
        void *rng;
        if (mbedtls_ti_trng_acquire(&rng) != 0) {
            return TI_PKA_HW_ERR;
        }
        gRngHandle = rng;
        ti_pka_handle = AsymCrypt_open(0U);
        mbedtls_ti_trng_release();
        if (ti_pka_handle == NULL) {
            s_pka_attrs.isOpen = 0U;   /* allow a retry */
            return TI_PKA_HW_ERR;
        }
    }
    return 0;
}

void ti_pka_wipe_ram(uint32_t words)
{
    CSL_Eip_29t2_ramRegs *r = (CSL_Eip_29t2_ramRegs *) TI_PKA_BASE;
    if (words > PKA_RAM_WORDS) {
        words = PKA_RAM_WORDS;
    }
    for (uint32_t i = 0; i < words; i++) {
        r->EIP_29T2_RAM_PKA_RAM.PKA_RAM[i] = 0U;
    }
}

void ti_pka_mpi_to_bn(uint32_t *bn, uint32_t words, const mbedtls_mpi *X)
{
    uint32_t i, n = (uint32_t) X->n;
    bn[0] = words;
    for (i = 0; i < words; i++) {
        bn[1 + i] = (i < n) ? (uint32_t) X->p[i] : 0U;
    }
}

int ti_pka_bn_to_mpi(mbedtls_mpi *X, const uint32_t *bn, uint32_t words)
{
    int ret = mbedtls_mpi_grow(X, words);
    if (ret != 0) {
        return ret;
    }
    for (uint32_t i = 0; i < (uint32_t) X->n; i++) {
        X->p[i] = (i < words) ? (mbedtls_mpi_uint) bn[1 + i] : 0U;
    }
    X->s = 1;
    return mbedtls_mpi_shrink(X, 1);
}

uint32_t ti_pka_mpi_words(const mbedtls_mpi *X)
{
    return (uint32_t) ((mbedtls_mpi_bitlen(X) + 31U) / 32U);
}

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */
