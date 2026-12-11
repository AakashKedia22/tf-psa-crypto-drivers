#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
#
# TI AM13E23x PSA crypto driver — AES only.
#-------------------------------------------------------------------------------

set(AM13E23X_TARGET_NAME ${AM13E23X_TARGET_PREFIX}am13e23x)

# The integrating build must point this at the TI MCU+ SDK driverlib headers
# that contain dl_aes.h and hw_memmap.h. The driver deliberately does not
# vendor a copy: the register definitions must match the silicon revision the
# image is built for.
if (NOT DEFINED AM13E23X_DRIVERLIB_INCLUDE)
    message(FATAL_ERROR
        "AM13E23X_DRIVERLIB_INCLUDE must be set to the TI MCU+ SDK driverlib "
        "include directory (the one containing dl_aes.h).")
endif()

add_subdirectory(low_level_driver)

# psa_driver_api/ is the next increment: it maps psa_status_t onto
# am13e23x_err_t and exposes the PSA cipher/AEAD entry points. Until it lands,
# this repository builds only the low-level driver.
# add_subdirectory(psa_driver_api)
