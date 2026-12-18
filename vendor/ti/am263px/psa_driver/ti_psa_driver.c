/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: entry points.  Gate 1: every entry point counts the call and answers PSA_ERROR_NOT_SUPPORTED, so the builtin
 * software does all the work.  The engines (ti_psa_dthe_*.c, ti_psa_pka_*.c) are added one family at a time.
 */
#include "psa/crypto.h"
#include "mbedtls/platform_util.h"
#include "psa_driver/ti_psa_int.h"
#include <kernel/dpl/DebugP.h>
#include "psa_driver/ti_psa_hw.h"

#if defined(TI_PSA_DRV_STATS)
uint32_t ti_psa_stat_calls[TI_PSA_N_ENTRIES];
uint32_t ti_psa_stat_hw[TI_PSA_N_ENTRIES];
#define ti_calls ti_psa_stat_calls
#define ti_hw ti_psa_stat_hw
#endif

#if defined(TI_PSA_DRV_STATS)
static uint32_t ti_ent_calls, ti_ent_bytes, ti_ent_fail;
static const char *const ti_names[TI_PSA_N_ENTRIES] = {
    "cipher_encrypt",
    "cipher_decrypt",
    "cipher_encrypt_setup",
    "cipher_decrypt_setup",
    "cipher_set_iv",
    "cipher_update",
    "cipher_finish",
    "cipher_abort",
    "aead_encrypt",
    "aead_decrypt",
    "aead_encrypt_setup",
    "aead_decrypt_setup",
    "aead_set_nonce",
    "aead_set_lengths",
    "aead_update_ad",
    "aead_update",
    "aead_finish",
    "aead_verify",
    "aead_abort",
    "mac_compute",
    "mac_sign_setup",
    "mac_verify_setup",
    "mac_update",
    "mac_sign_finish",
    "mac_verify_finish",
    "mac_abort",
    "hash_compute",
    "hash_setup",
    "hash_clone",
    "hash_update",
    "hash_finish",
    "hash_abort",
    "signature_sign_hash",
    "signature_verify_hash",
    "key_agreement",
    "generate_key",
    "export_public_key",
    "asymmetric_encrypt",
    "asymmetric_decrypt",
    "cmac_multi",
    "ccm_multi",
    "gcm_multi",
    "cmac_multi_sw",
    "ccm_multi_sw",
    "gcm_multi_sw",
};
#endif

void ti_psa_drv_stats_entropy(size_t bytes, int hw_ok)
{
#if defined(TI_PSA_DRV_STATS)
    ti_ent_calls++;
    if (hw_ok) { ti_ent_bytes += (uint32_t) bytes; } else { ti_ent_fail++; }
#else
    (void) bytes; (void) hw_ok;
#endif
}

uint32_t ti_psa_drv_stats_entropy_calls(void)
{
#if defined(TI_PSA_DRV_STATS)
    return ti_ent_calls;
#else
    return 0;
#endif
}

void ti_psa_drv_stats_reset(void)
{
#if defined(TI_PSA_DRV_STATS)
    ti_ent_calls = ti_ent_bytes = ti_ent_fail = 0;
    for (unsigned i = 0; i < TI_PSA_N_ENTRIES; i++) { ti_calls[i] = 0; ti_hw[i] = 0; }
#endif
}

uint32_t ti_psa_drv_stats_calls(ti_psa_entry_t e)
{
#if defined(TI_PSA_DRV_STATS)
    return ti_calls[e];
#else
    (void) e; return 0;
#endif
}

uint32_t ti_psa_drv_stats_hw(ti_psa_entry_t e)
{
#if defined(TI_PSA_DRV_STATS)
    return ti_hw[e];
#else
    (void) e; return 0;
#endif
}

void ti_psa_drv_stats_print(void)
{
#if defined(TI_PSA_DRV_STATS)
    uint32_t tc = 0, th = 0;
    for (unsigned i = 0; i < TI_PSA_N_ENTRIES; i++) {
        if (ti_calls[i] != 0 || ti_hw[i] != 0) {
            DebugP_log("TIPSA|%s|%lu|%lu\r\n", ti_names[i], (unsigned long) ti_calls[i], (unsigned long) ti_hw[i]);
        }
        tc += ti_calls[i]; th += ti_hw[i];
    }
    DebugP_log("TIPSA|ENTROPY|%lu calls|%lu bytes|%lu failed\r\n", (unsigned long) ti_ent_calls, (unsigned long) ti_ent_bytes, (unsigned long) ti_ent_fail);
    DebugP_log("TIPSA|TOTAL|%lu|%lu\r\n", (unsigned long) tc, (unsigned long) th);
#else
    DebugP_log("TIPSA|disabled (library built without TI_PSA_DRV_STATS)\r\n");
#endif
}

/* Weak so that the TRNG phase can provide the platform entropy elsewhere; nothing here yet. */

psa_status_t ti_psa_generate_key(const psa_key_attributes_t *attributes, uint8_t *key, size_t key_size, size_t *key_length)
{
    TI_PSA_STAT_CALL(GENERATE_KEY);
    (void) attributes;
    (void) key;
    (void) key_size;
    (void) key_length;
    return PSA_ERROR_NOT_SUPPORTED;
}


psa_status_t ti_psa_driver_init(void)
{
    return (ti_hw_init() == 0) ? PSA_SUCCESS : PSA_ERROR_HARDWARE_FAILURE;
}

void ti_psa_driver_free(void)
{
}
