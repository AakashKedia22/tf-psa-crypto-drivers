/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * TI AM263Px HSM Cortex-M4: platform constants and helpers of the TI PSA driver.
 *
 * Engine base addresses (SoC address map, CSL_HSM_*_U_BASE of the MCU+ SDK drivers/hw_include/am263px/cslr_soc_baseaddress.h):
 *   DTHE   0xCE000000   (public context registers; secure context: SHA 0xCE004000, AES 0xCE006000, public alias = secure + 0x1000)
 *   TRNG   0xCE00A000   (EIP-76)
 *   PKA    0xCE010000   (EIP-29T2, PKA RAM 0xCE014000)
 * The driver uses the DTHE public pages (0xCE005000 SHA, 0xCE007000 AES): that is the register map proven on the R5F.  Define
 * TI_HW_DTHE_SECURE_ALIAS=1 to use the secure pages instead (HSM only).
 */
#ifndef TI_PSA_HW_H
#define TI_PSA_HW_H

#include <stdint.h>

#ifndef TI_HW_CPU_MHZ
#define TI_HW_CPU_MHZ        200U           /* HSM Cortex-M4 clock, for cycle count -> microsecond */
#endif

#if defined(TI_HW_DTHE_SECURE_ALIAS) && TI_HW_DTHE_SECURE_ALIAS
#define TI_HW_SHA_BASE       (0xCE004000U)
#define TI_HW_AES_BASE       (0xCE006000U)
#else
#define TI_HW_SHA_BASE       (0xCE005000U)
#define TI_HW_AES_BASE       (0xCE007000U)
#endif
#define TI_HW_TRNG_BASE      (0xCE00A000U)
#define TI_HW_PKA_BASE       (0xCE010000U)
/* HSM_CTRL (SoC address 0x47000000): per engine reset control, field ASSERT [2:0], reset value 0 = released.  Only touched with
 * TI_HW_RELEASE_ENGINE_RESETS=1 (see ti_psa_hw.c). */
#define TI_HW_HSM_CTRL_BASE  (0x47000000U)

/* one time platform bring-up (cycle counter, optional engine reset release); idempotent */
int ti_hw_init(void);

#endif /* TI_PSA_HW_H */
