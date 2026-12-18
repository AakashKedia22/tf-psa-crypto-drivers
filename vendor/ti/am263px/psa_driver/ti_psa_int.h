/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: private definitions shared by the entry point files (counters).
 */
#ifndef TI_PSA_INT_H
#define TI_PSA_INT_H

#include <stdint.h>
#include "psa_driver/ti_psa_driver.h"

#if defined(TI_PSA_DRV_TRACE)
#include <kernel/dpl/DebugP.h>
#define TI_PSA_TRACE_CALL(n) DebugP_log("TI %s\r\n", #n)
#else
#define TI_PSA_TRACE_CALL(n) ((void) 0)
#endif

#if defined(TI_PSA_DRV_STATS)
extern uint32_t ti_psa_stat_calls[];
extern uint32_t ti_psa_stat_hw[];
#define TI_PSA_STAT_CALL(n) (TI_PSA_TRACE_CALL(n), ti_psa_stat_calls[TI_PSA_ID_##n]++)
#define TI_PSA_STAT_HW(n)   (ti_psa_stat_hw[TI_PSA_ID_##n]++)
#else
#define TI_PSA_STAT_CALL(n) ((void) 0)
#define TI_PSA_STAT_HW(n)   ((void) 0)
#endif

/* answer an entry point: count the hardware hit when the hardware did the work (anything but NOT_SUPPORTED) */
#define TI_PSA_RET(n, st) do { psa_status_t st_ = (st); if (st_ != PSA_ERROR_NOT_SUPPORTED) { TI_PSA_STAT_HW(n); } return st_; } while (0)

/* out = a ^ b over 16 bytes, word wise (any alignment: the compiler turns the memcpy into unaligned word accesses) */
static inline void ti_xor16(uint8_t *out, const uint8_t *a, const uint8_t *b)
{
    uint32_t x[4], y[4];
    __builtin_memcpy(x, a, 16);
    __builtin_memcpy(y, b, 16);
    x[0] ^= y[0]; x[1] ^= y[1]; x[2] ^= y[2]; x[3] ^= y[3];
    __builtin_memcpy(out, x, 16);
}

#endif /* TI_PSA_INT_H */
