#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
#
# Low-level AES driver for the TI AM13E23x AES/DTHE block.
#-------------------------------------------------------------------------------

add_library(${AM13E23X_TARGET_NAME} STATIC)

target_sources(${AM13E23X_TARGET_NAME}
    PRIVATE
        src/am13e23x_aes.c
)

target_include_directories(${AM13E23X_TARGET_NAME}
    PUBLIC
        include
    PRIVATE
        ../common
        ${AM13E23X_DRIVERLIB_INCLUDE}
)

# The driver is freestanding: no libc formatting, no dynamic allocation, no
# thread-local state. Callers that need printf-style logging should add it at
# the psa_driver_api layer, not here.
target_compile_options(${AM13E23X_TARGET_NAME}
    PRIVATE
        -Wall
        -Wextra
        -Werror
)
