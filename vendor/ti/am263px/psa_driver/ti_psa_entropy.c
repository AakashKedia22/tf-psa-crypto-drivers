/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * TF-PSA-Crypto random generator input for the AM263Px HSM: MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG.  The library calls
 * mbedtls_psa_external_get_random() for every random request, so every psa_generate_random() (and the nonces / blinding values drawn inside
 * the library) is served directly by the TRNG: raw engine output after the continuous tests of trng_hw.c, no software DRBG on top.
 * A health failure, timeout or stuck block makes the request fail with PSA_ERROR_INSUFFICIENT_ENTROPY (fail closed).
 *
 * Every call restarts the TRNG (trng_start() in trng_hw.c: quiesce, RNG_setup, enable, wait for the first block); the latency per call
 * is a board measurement item.
 */
#include "psa/crypto.h"
#include "psa_driver/ti_psa_driver.h"

#if defined(MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG) && TI_PSA_DRV_TRNG
#include "trng_hw.h"

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *output, size_t output_size, size_t *output_length)
{
    (void) context;
    *output_length = 0;
    if (ti_trng_read(output, output_size) != 0) {
        ti_psa_drv_stats_entropy(output_size, 0);
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    ti_psa_drv_stats_entropy(output_size, 1);
    *output_length = output_size;
    return PSA_SUCCESS;
}
#endif
