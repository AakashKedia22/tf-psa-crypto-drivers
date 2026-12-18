/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_CSLR_H
#define TI_SHIM_CSLR_H
#include <stdint.h>
#include <drivers/hw_include/csl_types.h>

#define CSL_FMK(PER_REG_FIELD, val)    (((val) << CSL_##PER_REG_FIELD##_SHIFT) & CSL_##PER_REG_FIELD##_MASK)
#define CSL_FEXT(reg, PER_REG_FIELD)   (((reg) & CSL_##PER_REG_FIELD##_MASK) >> CSL_##PER_REG_FIELD##_SHIFT)
#define CSL_FINS(reg, PER_REG_FIELD, val) \
    ((reg) = ((reg) & ~CSL_##PER_REG_FIELD##_MASK) | (((val) << CSL_##PER_REG_FIELD##_SHIFT) & CSL_##PER_REG_FIELD##_MASK))

#define CSL_REG_RD(p)        (*(p))
#define CSL_REG_WR(p, v)     (*(p) = (v))
#define CSL_REG32_RD(p)      (*(volatile const uint32_t *)(p))
#define CSL_REG32_WR(p, v)   (*(volatile uint32_t *)(p) = (uint32_t)(v))
#define CSL_REG32_FEXT(p, fld) ((CSL_REG32_RD(p) & (uint32_t)CSL_##fld##_MASK) >> CSL_##fld##_SHIFT)
#define CSL_REG32_FINS(p, fld, v) \
    CSL_REG32_WR((p), (CSL_REG32_RD(p) & ~(uint32_t)CSL_##fld##_MASK) | (((uint32_t)(v) << CSL_##fld##_SHIFT) & (uint32_t)CSL_##fld##_MASK))
#endif
