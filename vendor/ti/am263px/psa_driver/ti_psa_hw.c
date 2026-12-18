/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * TI AM263Px HSM Cortex-M4: platform shim of the TI PSA driver.  Replaces the MCU+ SDK DPL services the R5F version used
 * (ClockP, CycleCounterP, HwiP, SemaphoreP, DebugP, CacheP):
 *   - time base: the Cortex-M4 DWT cycle counter.  If it does not run (not implemented / trace disabled), a poll-count fallback
 *     keeps every timeout loop of the engine drivers finite.
 *   - no locks: the driver is only called from the TF-M Crypto partition, which handles one request at a time.  The engines are
 *     never touched from an interrupt.  Callers that add another client must add locking here (ti_hw_lock stubs are not provided).
 *   - no cache maintenance: the Cortex-M4 has no data cache, the engines are driven in CPU (non DMA) mode.
 */
#include <stdint.h>
#include "psa_driver/ti_psa_hw.h"

#define TI_DWT_CTRL    (*(volatile uint32_t *)0xE0001000U)
#define TI_DWT_CYCCNT  (*(volatile uint32_t *)0xE0001004U)
#define TI_DEMCR       (*(volatile uint32_t *)0xE000EDFCU)
#define TI_DEMCR_TRCENA (1UL << 24)
#define TI_DWT_CYCCNTENA (1UL << 0)

/* fallback pseudo cycles per poll when the DWT counter is not running (conservative: timeouts then take longer, never shorter
 * than the hardware needs: ~10 cycles per poll iteration is the minimum on a Cortex-M4) */
#define TI_SOFT_CYCLES_PER_CALL  10U

static uint8_t s_dwt_ok;
static uint8_t s_inited;
static uint32_t s_soft;
static uint32_t s_last, s_hi;
static uint32_t s_epoch_lo;

static void ti_enable_dwt(void)
{
    uint32_t a, b, i;
    TI_DEMCR |= TI_DEMCR_TRCENA;
    TI_DWT_CTRL |= TI_DWT_CYCCNTENA;
    a = TI_DWT_CYCCNT;
    for (i = 0; i < 64U; i++) {
        __asm volatile ("nop");
    }
    b = TI_DWT_CYCCNT;
    s_dwt_ok = (b != a) ? 1U : 0U;
}

uint32_t ti_hw_cycles(void)
{
    if (s_dwt_ok) {
        return TI_DWT_CYCCNT;
    }
    s_soft += TI_SOFT_CYCLES_PER_CALL;
    return s_soft;
}

/* 64 bit microseconds, monotonic as long as it is called at least once per 2^32 cycles (21 s at 200 MHz) */
uint64_t ti_hw_usec(void)
{
    uint32_t c = ti_hw_cycles();
    if (c < s_last) {
        s_hi++;
    }
    s_last = c;
    return (((uint64_t)s_hi << 32) | c) / TI_HW_CPU_MHZ - s_epoch_lo;
}

int ti_hw_init(void)
{
    if (s_inited) {
        return 0;
    }
    ti_enable_dwt();
#if defined(TI_HW_RELEASE_ENGINE_RESETS) && TI_HW_RELEASE_ENGINE_RESETS
    /* HSM_CTRL HSM_DTHE_RST_CTRL (0xA0), HSM_EIP57T (SHA) (0xA4), HSM_EIP76D (TRNG) (0xA8), HSM_EIP29T2 (PKA) (0xAC):
     * writing 0 releases the engine from reset (field ASSERT, reset value 0).  The HSM ROM / boot code normally leaves them released. */
    {
        volatile uint32_t *r = (volatile uint32_t *)(TI_HW_HSM_CTRL_BASE + 0xA0U);
        r[0] = 0U; r[1] = 0U; r[2] = 0U; r[3] = 0U;
    }
#endif
    s_epoch_lo = 0;
    s_inited = 1;
    return 0;
}
