/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: entry points (PSA driver specification signatures, transparent keys only).
 *
 * Called from the PSA dispatch (psa_crypto_driver_wrappers.h) ahead of the builtin software.  PSA_ERROR_NOT_SUPPORTED makes the
 * dispatch fall through to the builtin software; for multi-step operations the choice is made at setup only.
 */
#ifndef TI_PSA_DRIVER_H
#define TI_PSA_DRIVER_H

#include <stddef.h>
#include <stdint.h>
#include "psa/crypto_driver_common.h"
#include "psa/crypto_struct.h"
#include "psa_driver/ti_psa_driver_config.h"
#include "psa_driver/ti_psa_driver_contexts.h"

/* The dispatch only calls accelerators when this is defined */
#ifndef PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#define PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#endif

/* driver id of the multi-step operations (1 = builtin) */
/* TI_PSA_DRIVER_ID (operation owner id) is an enumerator of the driver id enum in psa_crypto_driver_wrappers.h. */

/* Driver life cycle, called from psa_driver_wrapper_init() / _free(): platform bring-up (cycle counter), engines are opened lazily. */
psa_status_t ti_psa_driver_init(void);
void ti_psa_driver_free(void);

#ifdef __cplusplus
extern "C" {
#endif

psa_status_t ti_psa_cipher_encrypt(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg, const uint8_t *iv, size_t iv_length, const uint8_t *input, size_t input_length, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t ti_psa_cipher_decrypt(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg, const uint8_t *input, size_t input_length, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t ti_psa_cipher_encrypt_setup(ti_psa_cipher_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg);
psa_status_t ti_psa_cipher_decrypt_setup(ti_psa_cipher_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg);
psa_status_t ti_psa_cipher_set_iv(ti_psa_cipher_operation_t *operation, const uint8_t *iv, size_t iv_length);
psa_status_t ti_psa_cipher_update(ti_psa_cipher_operation_t *operation, const uint8_t *input, size_t input_length, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t ti_psa_cipher_finish(ti_psa_cipher_operation_t *operation, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t ti_psa_cipher_abort(ti_psa_cipher_operation_t *operation);
psa_status_t ti_psa_aead_encrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_length, const uint8_t *additional_data, size_t additional_data_length, const uint8_t *plaintext, size_t plaintext_length, uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length);
psa_status_t ti_psa_aead_decrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_length, const uint8_t *additional_data, size_t additional_data_length, const uint8_t *ciphertext, size_t ciphertext_length, uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length);
psa_status_t ti_psa_aead_encrypt_setup(ti_psa_aead_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg);
psa_status_t ti_psa_aead_decrypt_setup(ti_psa_aead_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg);
psa_status_t ti_psa_aead_set_nonce(ti_psa_aead_operation_t *operation, const uint8_t *nonce, size_t nonce_length);
psa_status_t ti_psa_aead_set_lengths(ti_psa_aead_operation_t *operation, size_t ad_length, size_t plaintext_length);
psa_status_t ti_psa_aead_update_ad(ti_psa_aead_operation_t *operation, const uint8_t *input, size_t input_length);
psa_status_t ti_psa_aead_update(ti_psa_aead_operation_t *operation, const uint8_t *input, size_t input_length, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t ti_psa_aead_finish(ti_psa_aead_operation_t *operation, uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length, uint8_t *tag, size_t tag_size, size_t *tag_length);
psa_status_t ti_psa_aead_verify(ti_psa_aead_operation_t *operation, uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length, const uint8_t *tag, size_t tag_length);
psa_status_t ti_psa_aead_abort(ti_psa_aead_operation_t *operation);
psa_status_t ti_psa_mac_compute(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *input, size_t input_length, uint8_t *mac, size_t mac_size, size_t *mac_length);
psa_status_t ti_psa_mac_sign_setup(ti_psa_mac_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg);
psa_status_t ti_psa_mac_verify_setup(ti_psa_mac_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg);
psa_status_t ti_psa_mac_update(ti_psa_mac_operation_t *operation, const uint8_t *input, size_t input_length);
psa_status_t ti_psa_mac_sign_finish(ti_psa_mac_operation_t *operation, uint8_t *mac, size_t mac_size, size_t *mac_length);
psa_status_t ti_psa_mac_verify_finish(ti_psa_mac_operation_t *operation, const uint8_t *mac, size_t mac_length);
psa_status_t ti_psa_mac_abort(ti_psa_mac_operation_t *operation);
psa_status_t ti_psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length, uint8_t *hash, size_t hash_size, size_t *hash_length);
psa_status_t ti_psa_hash_setup(ti_psa_hash_operation_t *operation, psa_algorithm_t alg);
psa_status_t ti_psa_hash_clone(const ti_psa_hash_operation_t *source_operation, ti_psa_hash_operation_t *target_operation);
psa_status_t ti_psa_hash_update(ti_psa_hash_operation_t *operation, const uint8_t *input, size_t input_length);
psa_status_t ti_psa_hash_finish(ti_psa_hash_operation_t *operation, uint8_t *hash, size_t hash_size, size_t *hash_length);
psa_status_t ti_psa_hash_abort(ti_psa_hash_operation_t *operation);
psa_status_t ti_psa_signature_sign_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg, const uint8_t *hash, size_t hash_length, uint8_t *signature, size_t signature_size, size_t *signature_length);
psa_status_t ti_psa_signature_verify_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg, const uint8_t *hash, size_t hash_length, const uint8_t *signature, size_t signature_length);
psa_status_t ti_psa_key_agreement(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *peer_key, size_t peer_key_length, uint8_t *shared_secret, size_t shared_secret_size, size_t *shared_secret_length);
psa_status_t ti_psa_generate_key(const psa_key_attributes_t *attributes, uint8_t *key, size_t key_size, size_t *key_length);
psa_status_t ti_psa_export_public_key(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, uint8_t *data, size_t data_size, size_t *data_length);
psa_status_t ti_psa_asymmetric_encrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *input, size_t input_length, const uint8_t *salt, size_t salt_length, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t ti_psa_asymmetric_decrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg, const uint8_t *input, size_t input_length, const uint8_t *salt, size_t salt_length, uint8_t *output, size_t output_size, size_t *output_length);

/* ---- per entry point counters (test builds: library built with TI_PSA_DRV_STATS=1) ----
 * calls: the dispatch reached the entry point;  hw: the hardware engine executed it (not handed back to the software). */
typedef enum {
    TI_PSA_ID_CIPHER_ENCRYPT,
    TI_PSA_ID_CIPHER_DECRYPT,
    TI_PSA_ID_CIPHER_ENCRYPT_SETUP,
    TI_PSA_ID_CIPHER_DECRYPT_SETUP,
    TI_PSA_ID_CIPHER_SET_IV,
    TI_PSA_ID_CIPHER_UPDATE,
    TI_PSA_ID_CIPHER_FINISH,
    TI_PSA_ID_CIPHER_ABORT,
    TI_PSA_ID_AEAD_ENCRYPT,
    TI_PSA_ID_AEAD_DECRYPT,
    TI_PSA_ID_AEAD_ENCRYPT_SETUP,
    TI_PSA_ID_AEAD_DECRYPT_SETUP,
    TI_PSA_ID_AEAD_SET_NONCE,
    TI_PSA_ID_AEAD_SET_LENGTHS,
    TI_PSA_ID_AEAD_UPDATE_AD,
    TI_PSA_ID_AEAD_UPDATE,
    TI_PSA_ID_AEAD_FINISH,
    TI_PSA_ID_AEAD_VERIFY,
    TI_PSA_ID_AEAD_ABORT,
    TI_PSA_ID_MAC_COMPUTE,
    TI_PSA_ID_MAC_SIGN_SETUP,
    TI_PSA_ID_MAC_VERIFY_SETUP,
    TI_PSA_ID_MAC_UPDATE,
    TI_PSA_ID_MAC_SIGN_FINISH,
    TI_PSA_ID_MAC_VERIFY_FINISH,
    TI_PSA_ID_MAC_ABORT,
    TI_PSA_ID_HASH_COMPUTE,
    TI_PSA_ID_HASH_SETUP,
    TI_PSA_ID_HASH_CLONE,
    TI_PSA_ID_HASH_UPDATE,
    TI_PSA_ID_HASH_FINISH,
    TI_PSA_ID_HASH_ABORT,
    TI_PSA_ID_SIGNATURE_SIGN_HASH,
    TI_PSA_ID_SIGNATURE_VERIFY_HASH,
    TI_PSA_ID_KEY_AGREEMENT,
    TI_PSA_ID_GENERATE_KEY,
    TI_PSA_ID_EXPORT_PUBLIC_KEY,
    TI_PSA_ID_ASYMMETRIC_ENCRYPT,
    TI_PSA_ID_ASYMMETRIC_DECRYPT,
    TI_PSA_ID_CMAC_MULTI,   /* multi-step CMAC: calls = operations set up on the hardware, hw = engine passes (CBC chaining blocks) */
    TI_PSA_ID_CCM_MULTI,    /* multi-step CCM: calls = operations set up on the hardware, hw = engine passes (CBC-MAC, CTR, tag block) */
    TI_PSA_ID_GCM_MULTI,    /* multi-step GCM: calls = operations set up on the hardware, hw = engine passes (CTR runs, H, E(J0)) */
    TI_PSA_ID_CMAC_MULTI_SW,  /* hw = bulk pieces of multi-step operations run on the software AES (below TI_PSA_MULTI_HW_MIN) */
    TI_PSA_ID_CCM_MULTI_SW,
    TI_PSA_ID_GCM_MULTI_SW,
    TI_PSA_N_ENTRIES
} ti_psa_entry_t;

void ti_psa_drv_stats_entropy(size_t bytes, int hw_ok);   /* platform entropy requests (TI_PSA_DRV_TRNG) */
uint32_t ti_psa_drv_stats_entropy_calls(void);
void ti_psa_drv_stats_reset(void);
void ti_psa_drv_stats_print(void);   /* "TIPSA|<entry>|calls|hw" lines; one "disabled" line when the counters are compiled out */
uint32_t ti_psa_drv_stats_calls(ti_psa_entry_t e);
uint32_t ti_psa_drv_stats_hw(ti_psa_entry_t e);

#ifdef __cplusplus
}
#endif

#endif /* TI_PSA_DRIVER_H */
