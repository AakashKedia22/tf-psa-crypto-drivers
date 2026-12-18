#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
#
# PSA Crypto transparent driver for the TI AM263Px HSM (Cortex-M4): DTHE (AES, SHA), PKA (ECDSA, ECDH, RSA), TRNG.
#
# Usage (from the TF-M platform):
#   set(TI_AM263PX_PKA_FW_DIR <MCU+ SDK>/source/security/security_common/drivers/crypto/pka)
#   add_subdirectory(<this directory> ti_am263px_psa_driver)
#   target_link_libraries(<library that contains the TF-PSA-Crypto core> PRIVATE ti_am263px_psa_driver)
#   The platform must also give TI_PSA_DRIVER (see psa_driver/ti_psa_driver_config.h) and the TI_PSA_DRV_<engine> switches to every
#   consumer of the TF-PSA-Crypto headers (the operation contexts of the PSA driver interface depend on TI_PSA_DRIVER).
#-------------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.21)

# The PKA sequencer firmware (eip29t2_firmware.c/.h) is under the "TI Text File License" (Inside Secure firmware), not BSD-3: it is not
# part of this repository.  Point TI_AM263PX_PKA_FW_DIR at the MCU+ SDK directory that holds it.  Only the PKA (ECDSA / ECDH / RSA)
# needs it; without it (TI_AM263PX_PKA_FW_DIR empty) the PKA based families must be switched off.
set(TI_AM263PX_PKA_FW_DIR "" CACHE PATH "Directory of the MCU+ SDK security_common/drivers/crypto/pka (eip29t2_firmware.c/.h)")

set(_ti_drv_dir ${CMAKE_CURRENT_LIST_DIR})
set(_ti_sdk_pka_enabled OFF)
if(TI_AM263PX_PKA_FW_DIR AND EXISTS ${TI_AM263PX_PKA_FW_DIR}/eip29t2_firmware.c)
    set(_ti_sdk_pka_enabled ON)
endif()

set(_ti_srcs
    ${_ti_drv_dir}/psa_driver/ti_psa_driver.c
    ${_ti_drv_dir}/psa_driver/ti_psa_hw.c
    ${_ti_drv_dir}/psa_driver/ti_psa_cipher.c
    ${_ti_drv_dir}/psa_driver/ti_psa_hash.c
    ${_ti_drv_dir}/psa_driver/ti_psa_mac.c
    ${_ti_drv_dir}/psa_driver/ti_psa_aead.c
    ${_ti_drv_dir}/psa_driver/ti_psa_dthe_aes.c
    ${_ti_drv_dir}/psa_driver/ti_psa_dthe_sha.c
    ${_ti_drv_dir}/psa_driver/ti_psa_signature.c
    ${_ti_drv_dir}/psa_driver/ti_psa_ecdsa.c
    ${_ti_drv_dir}/psa_driver/ti_psa_ecdh.c
    ${_ti_drv_dir}/psa_driver/ti_psa_rsa.c
    ${_ti_drv_dir}/psa_driver/ti_psa_entropy.c
    ${_ti_drv_dir}/psa_driver/trng_hw.c
    ${_ti_drv_dir}/psa_driver/ti_psa_pka.c
    ${_ti_drv_dir}/psa_driver/ti_psa_pka_ecp.c
    ${_ti_drv_dir}/psa_driver/ti_psa_pka_ecdh.c
    ${_ti_drv_dir}/psa_driver/ti_psa_pka_rsa.c
    # BSD-3 engine sources of the MCU+ SDK security_common (copied verbatim, see low_level/README)
    ${_ti_drv_dir}/low_level/src/pka.c
    ${_ti_drv_dir}/low_level/src/rng.c
    ${_ti_drv_dir}/low_level/src/crypto_util.c
)
if(_ti_sdk_pka_enabled)
    list(APPEND _ti_srcs ${TI_AM263PX_PKA_FW_DIR}/eip29t2_firmware.c)
else()
    message(WARNING "TI_AM263PX_PKA_FW_DIR is not set or has no eip29t2_firmware.c: the PKA sequencer firmware is missing, the build of the PKA families will fail to link")
endif()

# INTERFACE library: its sources are compiled as part of the library that links it (the crypto library with the TF-PSA-Crypto core), with
# that library's configuration, include paths and flags.  The dispatch layer (psa_crypto_driver_wrappers.h, patched) and the driver
# therefore see the same headers, and there is no archive link order cycle between the driver and the builtin implementation.
add_library(ti_am263px_psa_driver INTERFACE)
target_sources(ti_am263px_psa_driver INTERFACE ${_ti_srcs})

target_include_directories(ti_am263px_psa_driver
    INTERFACE
        ${_ti_drv_dir}
        ${_ti_drv_dir}/low_level/include
)
if(_ti_sdk_pka_enabled)
    # <security_common/drivers/crypto/pka/eip29t2_firmware.h> is resolved in the SDK tree (after the copies of this repository)
    get_filename_component(_ti_sdk_sec_root "${TI_AM263PX_PKA_FW_DIR}/../../../.." ABSOLUTE)
    target_include_directories(ti_am263px_psa_driver AFTER INTERFACE ${_ti_sdk_sec_root})
endif()

target_compile_definitions(ti_am263px_psa_driver
    INTERFACE
        TI_PSA_DRIVER
        # HSM-native variant of the SDK PKA / RNG drivers: SOC_AM263PX, built for the Cortex-M4 (no __ARM_ARCH_7R__)
        SOC_AM263PX
        # no DPL, no locks, CPU (non-DMA) mode: see psa_driver/ti_psa_hw.c
        OS_NORTOS
)
