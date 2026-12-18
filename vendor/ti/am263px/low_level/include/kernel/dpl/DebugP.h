/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_DEBUGP_H
#define TI_SHIM_DEBUGP_H
/* No console in the secure image: logging is compiled out, an assertion that fails is ignored (the callers check their
 * arguments and return errors; the SDK uses DebugP_assert only as a debug aid). */
#define DebugP_assert(expr)  ((void)(expr))
#define DebugP_log(...)      ((void)0)
#endif
