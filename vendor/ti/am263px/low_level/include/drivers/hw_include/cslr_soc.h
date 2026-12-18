/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Minimal replacement for the MCU+ SDK header of the same name: just what the BSD-3 security_common engine
 * sources in low_level/ need, backed by the platform shim (psa_driver/ti_psa_hw.c).  Written for this port.
 */
#ifndef TI_SHIM_CSLR_SOC_H
#define TI_SHIM_CSLR_SOC_H
/* AM263Px base addresses of the crypto engines, as in the SDK's drivers/hw_include/am263px/cslr_soc_baseaddress.h
 * (CSL_HSM_*_U_BASE).  The engines the driver programs directly are in psa_driver/ti_psa_hw.h. */
#define CSL_HSM_DTHE_U_BASE   (0xCE000000UL)
#define CSL_HSM_SHA_U_BASE    (0xCE004000UL)   /* secure register page; the public page is +0x1000 */
#define CSL_HSM_AES_U_BASE    (0xCE006000UL)   /* secure register page; the public page is +0x1000 */
#define CSL_HSM_TRNG_U_BASE   (0xCE00A000UL)
#define CSL_HSM_PKA_U_BASE    (0xCE010000UL)
#define CSL_HSM_PKA_RAM_U_BASE (0xCE014000UL)
#endif
