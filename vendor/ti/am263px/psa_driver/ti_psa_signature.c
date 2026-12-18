/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver, signature entry points: sign_hash / verify_hash by key type: RSA (ti_psa_rsa.c, TI_PSA_DRV_RSA), ECDSA
 * (ti_psa_ecdsa.c, TI_PSA_DRV_ECDSA).  Everything else answers PSA_ERROR_NOT_SUPPORTED.
 */
#include "psa/crypto.h"
#include "psa_driver/ti_psa_int.h"

psa_status_t ti_rsa_sign_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                              const uint8_t *hash, size_t hash_length, uint8_t *signature, size_t signature_size, size_t *signature_length);
psa_status_t ti_rsa_verify_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                                const uint8_t *hash, size_t hash_length, const uint8_t *signature, size_t signature_length);

psa_status_t ti_ecdsa_sign_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                                const uint8_t *hash, size_t hash_length, uint8_t *signature, size_t signature_size,
                                size_t *signature_length);
psa_status_t ti_ecdsa_verify_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                                  const uint8_t *hash, size_t hash_length, const uint8_t *signature, size_t signature_length);

psa_status_t ti_psa_signature_sign_hash(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                        psa_algorithm_t alg, const uint8_t *hash, size_t hash_length, uint8_t *signature,
                                        size_t signature_size, size_t *signature_length)
{
    TI_PSA_STAT_CALL(SIGNATURE_SIGN_HASH);
    if (PSA_KEY_TYPE_IS_RSA(psa_get_key_type(attributes))) {
        TI_PSA_RET(SIGNATURE_SIGN_HASH, ti_rsa_sign_hash(attributes, key_buffer, key_buffer_size, alg, hash, hash_length, signature,
                                                         signature_size, signature_length));
    }
    if (PSA_KEY_TYPE_IS_ECC(psa_get_key_type(attributes))) {
        TI_PSA_RET(SIGNATURE_SIGN_HASH, ti_ecdsa_sign_hash(attributes, key_buffer, key_buffer_size, alg, hash, hash_length, signature,
                                                           signature_size, signature_length));
    }
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t ti_psa_signature_verify_hash(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                          psa_algorithm_t alg, const uint8_t *hash, size_t hash_length, const uint8_t *signature,
                                          size_t signature_length)
{
    TI_PSA_STAT_CALL(SIGNATURE_VERIFY_HASH);
    if (PSA_KEY_TYPE_IS_RSA(psa_get_key_type(attributes))) {
        TI_PSA_RET(SIGNATURE_VERIFY_HASH, ti_rsa_verify_hash(attributes, key_buffer, key_buffer_size, alg, hash, hash_length, signature,
                                                             signature_length));
    }
    if (PSA_KEY_TYPE_IS_ECC(psa_get_key_type(attributes))) {
        TI_PSA_RET(SIGNATURE_VERIFY_HASH, ti_ecdsa_verify_hash(attributes, key_buffer, key_buffer_size, alg, hash, hash_length, signature,
                                                               signature_length));
    }
    return PSA_ERROR_NOT_SUPPORTED;
}
