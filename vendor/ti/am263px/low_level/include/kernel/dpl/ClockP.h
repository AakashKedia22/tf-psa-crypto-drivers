/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_CLOCKP_H
#define TI_SHIM_CLOCKP_H
#include <stdint.h>
/* microseconds since ti_psa_driver_init() (64 bit, derived from the cycle counter) */
uint64_t ti_hw_usec(void);
static inline uint64_t ClockP_getTimeUsec(void) { return ti_hw_usec(); }
#endif
