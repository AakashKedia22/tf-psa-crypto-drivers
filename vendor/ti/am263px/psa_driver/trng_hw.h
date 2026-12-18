/*
 * Copyright (C) 2023-2026 Texas Instruments Incorporated
 * AM263Px TRNG (EIP-76 at 0xCE00A000) access for the R5F: ti_trng_read() and the lock/handle
 * the PKA driver needs.  See trng_hw.c.
 */
#ifndef MBEDTLS_TRNG_HW_H
#define MBEDTLS_TRNG_HW_H

#include <stdint.h>
#include <stddef.h>
#include "psa_driver/ti_psa_driver_config.h"

#if TI_PSA_HAVE_R5F_PKA_RNG

/* Take the TRNG lock, bring the engine to a known state (disabled, flags acknowledged, set up in
 * plain TRNG mode) and wait for the first block.  *rng_handle is the SDK RNG handle for RNG_read().
 * Returns 0 or MBEDTLS_ERR_PLATFORM_HW_ACCEL_FAILED (lock NOT held on error). */
int mbedtls_ti_trng_acquire(void **rng_handle);
/* Disable the engine again and drop the lock. */
void mbedtls_ti_trng_release(void);

/* Diagnostic snapshot of the engine registers (selftest / report) */
typedef struct {
    uint32_t eip_rev, options, config, alarmcnt, froenable, alarmmask, alarmstop, spb_tests;
    uint32_t status_last;      /* TRNG_STATUS while the last request was running */
    uint32_t alarmcnt_last;    /* TRNG_ALARMCNT at the end of the last request */
    uint32_t blocks_ok, blocks_total_us_x16;
} mbedtls_ti_trng_info_t;
void mbedtls_ti_trng_info(mbedtls_ti_trng_info_t *info);

/* PSA entropy source: fills exactly len bytes from the TRNG (raw engine output, SAMPLE_CYCLES 128); 0 or -1, output wiped on error */
int ti_trng_read(unsigned char *output, size_t len);

/* test hook: 0 = off, 1 = behave as if the first block never became ready (timeout),
 * 2 = behave as if a health flag was set */
extern volatile uint32_t mbedtls_ti_trng_inject;
/* (reason << 28) | detail of the last failure, see trng_hw.c */
extern volatile uint32_t mbedtls_ti_trng_fail;

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */

#endif
