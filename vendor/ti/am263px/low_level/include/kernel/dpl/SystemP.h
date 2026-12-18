/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_SYSTEMP_H
#define TI_SHIM_SYSTEMP_H
#include <stdint.h>
#include <kernel/dpl/DebugP.h>   /* the SDK sources take DebugP_assert from here */
#define SystemP_SUCCESS      ((int32_t)0)
#define SystemP_FAILURE      ((int32_t)-1)
#define SystemP_TIMEOUT      ((int32_t)-2)
#define SystemP_NO_WAIT      ((uint32_t)0)
#define SystemP_WAIT_FOREVER ((uint32_t)-1)
#endif
