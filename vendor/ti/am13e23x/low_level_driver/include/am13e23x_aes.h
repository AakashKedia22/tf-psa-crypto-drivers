/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Low-level AES driver for the TI AM13E23x (Cortex-M33) AES/DTHE block.
 *
 * This is the register-level layer over the TI MCU+ SDK driverlib. It has no
 * PSA dependency and knows nothing about keys-as-PSA-objects, policies or
 * lifetimes: it takes raw key bytes and raw buffers.
 *
 * Scope: AES-128/192/256 with ECB, CBC, CTR, GCM and CCM encryption and
 * decryption. No hashing, no public-key, no MAC beyond what CCM/GCM do
 * internally. The AM13E23x has no other crypto accelerator.
 *
 * Thread-safety: none. The hardware is a single shared block; callers must
 * serialise. psa_driver_api/ is responsible for that.
 */

#ifndef AM13E23X_AES_H
#define AM13E23X_AES_H

#include <stddef.h>
#include <stdint.h>

#include "am13e23x_driver_error.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AM13E23X_AES_BLOCK_SIZE 16u

typedef enum {
    AM13E23X_AES_KEY_128 = 16u,
    AM13E23X_AES_KEY_192 = 24u,
    AM13E23X_AES_KEY_256 = 32u,
} am13e23x_aes_key_size_t;

/**
 * Enable the peripheral and prepare the driver for use.
 *
 * Idempotent. Called lazily by the operations below, so an application does
 * not have to remember to call it, but calling it early makes the first
 * operation's latency predictable.
 */
am13e23x_err_t am13e23x_aes_init(void);

/**
 * Load an AES key into the engine.
 *
 * The key stays resident until replaced or the peripheral is disabled. All
 * following operations use it, so a caller mixing keys must reload.
 *
 * @param key       Key bytes.
 * @param key_len   One of 16, 24 or 32.
 */
am13e23x_err_t am13e23x_aes_set_key(const uint8_t *key, size_t key_len);

/** ECB, one or more blocks. len must be a non-zero multiple of 16. */
am13e23x_err_t am13e23x_aes_ecb_encrypt(const uint8_t *in, uint8_t *out, size_t len);
am13e23x_err_t am13e23x_aes_ecb_decrypt(const uint8_t *in, uint8_t *out, size_t len);

/**
 * CBC. len must be a non-zero multiple of 16. iv is 16 bytes and is not
 * modified; the caller keeps the chaining state if it needs it.
 */
am13e23x_err_t am13e23x_aes_cbc_encrypt(const uint8_t *iv, const uint8_t *in,
                                        uint8_t *out, size_t len);
am13e23x_err_t am13e23x_aes_cbc_decrypt(const uint8_t *iv, const uint8_t *in,
                                        uint8_t *out, size_t len);

/**
 * CTR. iv is the initial 16-byte counter block.
 *
 * Limitation: unlike PSA's CTR (a stream cipher), this entry point requires
 * len to be a multiple of 16. Partial trailing blocks are the caller's
 * problem until counter carry-over buffering is implemented.
 */
am13e23x_err_t am13e23x_aes_ctr_crypt(const uint8_t *iv, const uint8_t *in,
                                      uint8_t *out, size_t len);

/**
 * GCM encryption.
 *
 * Derives the GHASH subkey internally (AES-ECB of a zero block) before
 * programming the engine, because DL_AES_setGCMHashKey takes the raw H value
 * rather than computing it.
 *
 * @param iv, iv_len      Nonce; any length accepted by the hardware.
 * @param aad, aad_len    Additional authenticated data, may be NULL/0.
 * @param in, len         Plaintext, may be NULL/0 for an auth-only tag.
 * @param out             Ciphertext, may be NULL when len is 0.
 * @param tag, tag_len    Output tag, 4..16 bytes.
 */
am13e23x_err_t am13e23x_aes_gcm_encrypt(const uint8_t *iv, size_t iv_len,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t *in, uint8_t *out, size_t len,
                                        uint8_t *tag, size_t tag_len);

/**
 * GCM decryption. Verifies the tag; returns AM13E23X_ERR_INVALID_ARG on
 * mismatch so callers cannot mistake a forged message for a decryption failure.
 */
am13e23x_err_t am13e23x_aes_gcm_decrypt(const uint8_t *iv, size_t iv_len,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t *in, uint8_t *out, size_t len,
                                        const uint8_t *tag, size_t tag_len);

#ifdef __cplusplus
}
#endif

#endif /* AM13E23X_AES_H */
