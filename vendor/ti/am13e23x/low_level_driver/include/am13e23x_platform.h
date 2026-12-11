/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Platform hooks required by the AM13E23x AES driver.
 *
 * The driver must not assume how the integrating image brings the AES block
 * out of reset or gates its clock; that differs between a bare-metal SDK build
 * (SysConfig-generated init) and an RTOS image. The application supplies these
 * two functions, which keeps the driver portable and testable.
 */

#ifndef AM13E23X_PLATFORM_H
#define AM13E23X_PLATFORM_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Power and clock the AES peripheral.
 *
 * Must be called once before any other driver entry point, and must be
 * idempotent: the driver calls it lazily on first use.
 */
void am13e23x_platform_aes_enable(void);

/**
 * Optional. Release the AES peripheral clock for low-power builds.
 *
 * May be a no-op. If implemented, the driver will call enable() again on the
 * next use.
 */
void am13e23x_platform_aes_disable(void);

#ifdef __cplusplus
}
#endif

#endif /* AM13E23X_PLATFORM_H */
