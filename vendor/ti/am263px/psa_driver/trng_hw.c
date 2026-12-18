/*
 * Copyright (C) 2023-2026 Texas Instruments Incorporated
 *
 * TRNG (Inside Secure EIP-76 "TRNG" behind the DTHE/CA block, registers at 0xCE00A000) as the mbedTLS
 * entropy source, accessed directly from the HSM Cortex-M4 with the SDK RNG driver (rng.c) in plain TRNG mode
 * (mode 0, no DRBG).  Port of the R5F driver: on the HSM the engine is owned by the core that runs this code (no firewall opening needed,
 * see TI_PSA_HAVE_R5F_PKA_RNG in psa_driver/ti_psa_driver_config.h); no locking (single client, see ti_psa_hw.c).
 *
 * Every request starts from a clean slate (the security core may have used the engine):
 * TRNG_CONTROL = 0, every flag in TRNG_STATUS acknowledged, then RNG_setup().  RNG_setup() programs
 * TRNG_CONFIG (SAMPLE_CYCLES = 5, the other fields 0; trng_start() then raises SAMPLE_CYCLES to 128), TRNG_ALARMCNT = 0xFF (alarm threshold 255,
 * shutdown threshold 0), TRNG_ALARMMASK = 0, TRNG_ALARMSTOP = 0, TRNG_FROENABLE = 0xFF and sets
 * TRNG_CONTROL.ENABLE_TRNG; NO_WHITENING (TRNG_CONTROL bit 11) stays 0, i.e. the engine's own
 * post-processing/conditioning is on.
 *
 * TI_PSA_DRV_TRNG (psa_driver/ti_psa_driver_config.h): ti_trng_read() fills the PSA entropy request of
 * mbedtls_psa_external_get_random() (ti_psa_entropy.c), raw engine output, reported as full entropy.
 *
 * Fail closed: any health flag in TRNG_STATUS (SHUTDOWN_OFLO, STUCK_OUT, NOISE_FAIL, RUN/LONG_RUN/
 * POKER/MONOBIT_FAIL, STUCK_NRBG, REPCNT_FAIL, APROP_FAIL), a block that does not become ready within
 * 100 ms, or a block that is all-zero, all-ones or equal to the previous block (software continuous
 * test) ends the request with an error, *olen = 0 and the output buffer wiped.
 *
 * The PKA driver shares the engine (AsymCrypt_open() runs RNG_setup(gRngHandle); ECDSA nonce / key
 * generation call RNG_read()): one lock covers both, see mbedtls_ti_trng_acquire().
 */
#include "psa_driver/ti_psa_driver_config.h"

#if TI_PSA_HAVE_R5F_PKA_RNG
#include <string.h>
#include "mbedtls/platform_util.h"
#include <kernel/dpl/ClockP.h>
#include <security_common/drivers/crypto/rng/rng.h>
#include <security_common/drivers/crypto/pka/pka.h>
#include "trng_hw.h"
#include "psa_driver/ti_psa_hw.h"

#define TI_TRNG_BASE        TI_HW_TRNG_BASE
#define HW_ERR              (-1)
#ifndef MBEDTLS_TI_TRNG_SAMPLE_CYCLES
#define MBEDTLS_TI_TRNG_SAMPLE_CYCLES 128U
#endif
#define BLOCK_BYTES         16U
#define BLOCK_TIMEOUT_US    (100000U)

#define ACK_ALL (CSL_CP_ACE_TRNG_INTACK_READY_ACK_MASK | CSL_CP_ACE_TRNG_INTACK_SHUTDOWN_OFLO_ACK_MASK | \
                 CSL_CP_ACE_TRNG_INTACK_STUCK_OUT_ACK_MASK | CSL_CP_ACE_TRNG_INTACK_NOISE_FAIL_ACK_MASK | \
                 CSL_CP_ACE_TRNG_INTACK_RUN_FAIL_ACK_MASK | CSL_CP_ACE_TRNG_INTACK_LONG_RUN_FAIL_ACK_MASK | \
                 CSL_CP_ACE_TRNG_INTACK_POKER_FAIL_ACK_MASK | CSL_CP_ACE_TRNG_INTACK_MONOBIT_FAIL_ACK_MASK | \
                 CSL_CP_ACE_TRNG_INTACK_TEST_READY_ACK_MASK | CSL_CP_ACE_TRNG_INTACK_STUCK_NRBG_ACK_MASK | \
                 CSL_CP_ACE_TRNG_INTACK_REPCNT_FAIL_ACK_MASK | CSL_CP_ACE_TRNG_INTACK_APROP_FAIL_ACK_MASK)
#define FAULTS  (CSL_CP_ACE_TRNG_STATUS_SHUTDOWN_OFLO_MASK | CSL_CP_ACE_TRNG_STATUS_STUCK_OUT_MASK | \
                 CSL_CP_ACE_TRNG_STATUS_NOISE_FAIL_MASK | CSL_CP_ACE_TRNG_STATUS_RUN_FAIL_MASK | \
                 CSL_CP_ACE_TRNG_STATUS_LONG_RUN_FAIL_MASK | CSL_CP_ACE_TRNG_STATUS_POKER_FAIL_MASK | \
                 CSL_CP_ACE_TRNG_STATUS_MONOBIT_FAIL_MASK | CSL_CP_ACE_TRNG_STATUS_STUCK_NRBG_MASK | \
                 CSL_CP_ACE_TRNG_STATUS_REPCNT_FAIL_MASK | CSL_CP_ACE_TRNG_STATUS_APROP_FAIL_MASK)

/* SDK instance table (the application provides it; weak so a SysConfig generated one wins) */
static RNG_Attrs s_attrs = {
    .caBaseAddr = 0U, .rngBaseAddr = TI_TRNG_BASE, .mode = 0U, .isOpen = 0U, .faultStatus = 0U,
    .seedValue = NULL, .seedSizeInDwords = 0U,
};
__attribute__((weak)) RNG_Config gRngConfig[1U] = { { &s_attrs } };
__attribute__((weak)) uint32_t gRngConfigNum = 1U;
/* used by pka.c (AsymCrypt_open() RNG_setup, ECDSA nonce); set while the TRNG lock is held */
__attribute__((weak)) RNG_Handle gRngHandle;

volatile uint32_t mbedtls_ti_trng_inject;
static RNG_Handle s_handle;
static mbedtls_ti_trng_info_t s_info;
volatile uint32_t mbedtls_ti_trng_fail;   /* (reason << 28) | detail of the last failure: 1 health flag (TRNG_STATUS), 2 timeout (TRNG_STATUS), 3 flag after a block, 4 stuck block (first word) */

#define REGS ((CSL_Cp_aceTrngRegs *) TI_TRNG_BASE)

static int trng_lock(void) { return 0; }
static void trng_unlock(void) { }

static void trng_quiesce(void)
{
    REGS->TRNG_CONTROL = 0U;
    REGS->TRNG_STATUS = ACK_ALL;
}

/* lock held: wait for the next block with a bounded poll and a health check on every iteration */
static int trng_wait_block(void)
{
    uint64_t t0 = ClockP_getTimeUsec();
    for (;;) {
        uint32_t st = REGS->TRNG_STATUS;
        s_info.status_last = st;
        if ((st & FAULTS) != 0U || mbedtls_ti_trng_inject == 2U) {
            mbedtls_ti_trng_fail = (1U << 28) | (st & 0x0FFFFFFFU);
            return HW_ERR;
        }
        if ((st & CSL_CP_ACE_TRNG_STATUS_READY_MASK) != 0U && mbedtls_ti_trng_inject != 1U) {
            return 0;
        }
        if (ClockP_getTimeUsec() - t0 > BLOCK_TIMEOUT_US || mbedtls_ti_trng_inject == 1U) {
            mbedtls_ti_trng_fail = (2U << 28) | (st & 0x0FFFFFFFU);
            return HW_ERR;
        }
    }
}

/* lock held, engine quiesced by the caller */
static int trng_start(void)
{
    if (s_handle == NULL) {
        s_handle = RNG_open(0U);
        if (s_handle == NULL) {
            gRngConfig[0].attrs->isOpen = 0U;
            return HW_ERR;
        }
    }
    trng_quiesce();
    if (RNG_setup(s_handle) != RNG_RETURN_SUCCESS) {
        return HW_ERR;
    }
    /* RNG_setup() programs SAMPLE_CYCLES = 5; with that the output showed adjacent-bit correlation of up to 20
     * standard deviations over 1 MiB, varying from run to run (selftest history in results/hw_rng).  Sample
     * more slowly: SAMPLE_CYCLES = 128 gave no measurable correlation (lags 1..32, ones, runs). */
    REGS->TRNG_CONTROL = 0U;
    REGS->TRNG_CONFIG = (REGS->TRNG_CONFIG & ~CSL_CP_ACE_TRNG_CONFIG_SAMPLE_CYCLES_MASK) |
                        ((MBEDTLS_TI_TRNG_SAMPLE_CYCLES << CSL_CP_ACE_TRNG_CONFIG_SAMPLE_CYCLES_SHIFT) &
                         CSL_CP_ACE_TRNG_CONFIG_SAMPLE_CYCLES_MASK);
    REGS->TRNG_CONTROL = (1U << CSL_CP_ACE_TRNG_CONTROL_ENABLE_TRNG_SHIFT);
    return 0;
}

int mbedtls_ti_trng_acquire(void **rng_handle)
{
    int ret = trng_lock();
    if (ret != 0) {
        return ret;
    }
    ret = trng_start();
    if (ret == 0) {
        ret = trng_wait_block();   /* first block ready: RNG_read() will not spin */
    }
    if (ret != 0) {
        trng_quiesce();
        trng_unlock();
        return ret;
    }
    *rng_handle = s_handle;
    return 0;
}

void mbedtls_ti_trng_release(void)
{
    trng_quiesce();
    trng_unlock();
}

void mbedtls_ti_trng_info(mbedtls_ti_trng_info_t *info)
{
    CSL_Cp_aceTrngRegs *r = REGS;
    s_info.eip_rev = r->TRNG_EIP_REV;
    s_info.options = r->TRNG_OPTIONS;
    s_info.config = r->TRNG_CONFIG;
    s_info.alarmcnt = r->TRNG_ALARMCNT;
    s_info.froenable = r->TRNG_FROENABLE;
    s_info.alarmmask = r->TRNG_ALARMMASK;
    s_info.alarmstop = r->TRNG_ALARMSTOP;
    s_info.spb_tests = r->TRNG_SPB_TESTS;
    *info = s_info;
}

/*
 * Fills exactly `len` bytes (any length, any alignment) from the TRNG: 0, or -1 with the output wiped.
 */
int ti_trng_read(unsigned char *output, size_t len)
{
    uint32_t blk[4], prev[4] = { 0, 0, 0, 0 };
    size_t done = 0;
    int ret;

    if (len == 0) {
        return 0;
    }
    if ((ret = trng_lock()) != 0) {
        return HW_ERR;
    }
    ret = trng_start();
    while (ret == 0 && done < len) {
        size_t n = len - done < BLOCK_BYTES ? len - done : BLOCK_BYTES;
        uint32_t st;
        if ((ret = trng_wait_block()) != 0) {
            break;
        }
        if (RNG_read(s_handle, blk) != RNG_RETURN_SUCCESS) {
            ret = HW_ERR;
            break;
        }
        st = REGS->TRNG_STATUS;
        s_info.status_last = st;
        s_info.alarmcnt_last = REGS->TRNG_ALARMCNT;
        if ((st & FAULTS) != 0U) {
            mbedtls_ti_trng_fail = (3U << 28) | (st & 0x0FFFFFFFU);
            ret = HW_ERR;
            break;
        }
        /* software continuous test on the conditioned blocks: stuck at 0 / all ones / repeated block */
        if ((blk[0] | blk[1] | blk[2] | blk[3]) == 0U ||
            (blk[0] & blk[1] & blk[2] & blk[3]) == 0xFFFFFFFFU ||
            (done != 0 && memcmp(blk, prev, sizeof(blk)) == 0)) {
            mbedtls_ti_trng_fail = (4U << 28) | (blk[0] & 0x0FFFFFFFU);
            ret = HW_ERR;
            break;
        }
        memcpy(prev, blk, sizeof(prev));
        memcpy(output + done, blk, n);
        done += n;
        s_info.blocks_ok++;
    }
    trng_quiesce();
    trng_unlock();
    mbedtls_platform_zeroize(blk, sizeof(blk));
    mbedtls_platform_zeroize(prev, sizeof(prev));
    if (ret != 0) {
        mbedtls_platform_zeroize(output, len);
        return HW_ERR;
    }
    return 0;
}

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */
