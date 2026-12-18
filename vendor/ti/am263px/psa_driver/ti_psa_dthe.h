/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: DTHE engine access (AES block, SHA block) used by the ti_psa_* entry points.  The engine code is the register
 * level code of the 3.6.8 port (mbedtls_ti/engines_3_6), without the mbedTLS ALT context types.
 *
 * Serialisation: the functions here take the engine lock themselves (short operations: interrupt-off section; long ones: DPL
 * mutex; none on NoRTOS), so the callers need no locking of their own.  A hardware failure returns -1 (never hidden by a
 * software fallback in this layer: the entry points map it to PSA_ERROR_HARDWARE_FAILURE).
 */
#ifndef TI_PSA_DTHE_H
#define TI_PSA_DTHE_H

#include <stddef.h>
#include <stdint.h>

#define TI_DTHE_AES_ECB 0
#define TI_DTHE_AES_CBC 1
#define TI_DTHE_AES_CTR 2

/* AES over len bytes (non-zero multiple of 16).  key_len 16 / 24 / 32.  CBC / CTR: iv (16 bytes) is the chaining value / counter
 * block and is updated.  CTR always runs in the encrypt direction (128 bit big endian counter, wrap handled in software).
 * out == NULL (CBC encrypt only): the output is discarded, iv receives the last ciphertext block (CBC-MAC). */
int ti_dthe_aes_xcrypt(const uint8_t *key, size_t key_len, int mode, int encrypt, uint8_t *iv,
                       const uint8_t *in, uint8_t *out, size_t len);

/* CTR over any length (whole blocks on the engine, the tail through one keystream block).  ctr: counter block, updated; ks / ks_off: the
 * unused part of the current keystream block (ks_off = 0: none left), carried between calls of a multi-step operation. */
int ti_dthe_aes_ctr(const uint8_t *key, size_t key_len, uint8_t ctr[16], uint8_t ks[16], uint8_t *ks_off,
                    const uint8_t *in, uint8_t *out, size_t len);

/* SHA engine.  `state` is the register image of the intermediate digest: its bytes (little endian words) ARE the digest byte stream of
 * the algorithm (MD5: 4 words, SHA-1: 5, SHA-224/256: 8, SHA-384/512: 16).  nblocks whole blocks (64 B; 128 B for SHA-384 / 512), data
 * may be unaligned. */
#define TI_DTHE_SHA_MD5      0
#define TI_DTHE_SHA_SHA1     1
#define TI_DTHE_SHA_SHA224   2
#define TI_DTHE_SHA_SHA256   3
#define TI_DTHE_SHA_SHA384   4
#define TI_DTHE_SHA_SHA512   5
int ti_dthe_sha_blocks(int alg, uint32_t *state, const uint8_t *data, size_t nblocks);

#endif /* TI_PSA_DTHE_H */
