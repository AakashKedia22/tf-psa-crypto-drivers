/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Error codes for the TI AM13E23x low-level PSA driver.
 *
 * Intentionally independent of PSA headers: the register-level driver must
 * be usable from tests and bare-metal bring-up code that does not link PSA.
 * psa_driver_api/ maps these onto psa_status_t.
 */

#ifndef AM13E23X_DRIVER_ERROR_H
#define AM13E23X_DRIVER_ERROR_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    AM13E23X_ERR_OK = 0,
    /** A pointer or length argument was rejected. */
    AM13E23X_ERR_INVALID_ARG,
    /** The requested algorithm or key size is outside this driver's scope. */
    AM13E23X_ERR_NOT_SUPPORTED,
    /** The platform hooks were not initialised before use. */
    AM13E23X_ERR_NOT_INIT,
    /** The AES engine did not signal output-ready within the poll budget. */
    AM13E23X_ERR_HW_TIMEOUT,
    /** driverlib returned an alignment or status failure. */
    AM13E23X_ERR_HW,
} am13e23x_err_t;

#ifdef __cplusplus
}
#endif

#endif /* AM13E23X_DRIVER_ERROR_H */
