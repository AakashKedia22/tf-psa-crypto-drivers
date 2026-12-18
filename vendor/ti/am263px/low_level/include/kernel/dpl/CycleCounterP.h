/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_CYCLECOUNTERP_H
#define TI_SHIM_CYCLECOUNTERP_H
#include <stdint.h>
/* free running 32 bit CPU cycle counter (DWT CYCCNT, or a poll-count based fallback, see ti_psa_hw.c) */
uint32_t ti_hw_cycles(void);
static inline uint32_t CycleCounterP_getCount32(void) { return ti_hw_cycles(); }
#endif
