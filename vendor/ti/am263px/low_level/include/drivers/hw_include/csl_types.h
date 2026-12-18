/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_CSL_TYPES_H
#define TI_SHIM_CSL_TYPES_H
#include <stdint.h>
typedef uint16_t Bool;
#ifndef NULL_PTR
#define NULL_PTR ((void *)0)
#endif
#ifndef TRUE
#define TRUE  ((Bool)1)
#endif
#ifndef FALSE
#define FALSE ((Bool)0)
#endif
#endif
