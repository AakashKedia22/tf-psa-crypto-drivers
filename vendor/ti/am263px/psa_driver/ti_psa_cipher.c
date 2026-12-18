/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver, cipher entry points: AES-ECB (no padding), AES-CBC (no padding, PKCS#7) and AES-CTR on the DTHE AES engine.
 *
 * Rules: only the well formed cases run on the hardware.  Anything else (other algorithms, other key types, lengths that are not
 * block multiples where the algorithm needs it, output buffers that are too small, empty input) answers PSA_ERROR_NOT_SUPPORTED
 * so that the builtin software produces the specified result and error code.  Multi-step operations choose hardware or software at
 * setup only; once set up on the hardware an operation stays there.
 */
#include <string.h>
#include "psa/crypto.h"
#include "mbedtls/platform_util.h"
#include "psa_driver/ti_psa_int.h"
#include "psa_driver/ti_psa_dthe.h"

#define BS 16U

/* ---- helpers ------------------------------------------------------------------------------------------------------------ */

#if TI_PSA_DRV_AES
/* 1 = this driver does key / alg, mode set to TI_DTHE_AES_*, padding set to 1 for PKCS#7 */
static int cipher_supported(const psa_key_attributes_t *attributes, size_t key_length, psa_algorithm_t alg, int *mode, int *padding)
{
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_AES) {
        return 0;
    }
    if (key_length != 16 && key_length != 24 && key_length != 32) {
        return 0;
    }
    *padding = 0;
    switch (alg) {
        case PSA_ALG_ECB_NO_PADDING: *mode = TI_DTHE_AES_ECB; return 1;
        case PSA_ALG_CBC_NO_PADDING: *mode = TI_DTHE_AES_CBC; return 1;
        case PSA_ALG_CBC_PKCS7:      *mode = TI_DTHE_AES_CBC; *padding = 1; return 1;
        case PSA_ALG_CTR:            *mode = TI_DTHE_AES_CTR; return 1;
        default: return 0;
    }
}

static psa_status_t hw_status(int rc)
{
    return rc == 0 ? PSA_SUCCESS : PSA_ERROR_HARDWARE_FAILURE;
}

/* PKCS#7 padding length of the last plaintext block; *bad = 1 when the padding is invalid.  No branch or table lookup depends on
 * the block contents (masks of the arithmetic shift of a difference). */
static size_t pkcs7_unpad(const uint8_t blk[16], size_t *bad)
{
    int32_t pad = blk[15];
    uint32_t invalid = (uint32_t) ((pad - 1) >> 31) | (uint32_t) ((16 - pad) >> 31);   /* pad == 0, pad > 16 */
    for (int32_t i = 0; i < 16; i++) {
        uint32_t in_pad = ~(uint32_t) ((i + pad - 16) >> 31);           /* i >= 16 - pad */
        uint32_t differs = (uint32_t) ((0 - (int32_t) (blk[i] ^ pad)) >> 31);
        invalid |= in_pad & differs;
    }
    *bad = invalid & 1U;
    return (size_t) pad;
}
#endif /* TI_PSA_DRV_AES */

/* ---- one shot ----------------------------------------------------------------------------------------------------------- */

psa_status_t ti_psa_cipher_encrypt(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg,
                                   const uint8_t *iv, size_t iv_length, const uint8_t *input, size_t input_length,
                                   uint8_t *output, size_t output_size, size_t *output_length)
{
    TI_PSA_STAT_CALL(CIPHER_ENCRYPT);
#if TI_PSA_DRV_AES
    int mode, padding;
    uint8_t ivw[16];
    psa_status_t st = PSA_SUCCESS;
    size_t need;

    if (!cipher_supported(attributes, key_length, alg, &mode, &padding) || input_length == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if ((mode == TI_DTHE_AES_ECB && iv_length != 0) || (mode != TI_DTHE_AES_ECB && iv_length != 16)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (mode == TI_DTHE_AES_CTR) {
        uint8_t ks[16], off = 0;
        if (output_size < input_length) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        memcpy(ivw, iv, 16);
        st = hw_status(ti_dthe_aes_ctr(key, key_length, ivw, ks, &off, input, output, input_length));
        mbedtls_platform_zeroize(ks, sizeof(ks));
        mbedtls_platform_zeroize(ivw, sizeof(ivw));
        if (st == PSA_SUCCESS) { *output_length = input_length; }
        TI_PSA_RET(CIPHER_ENCRYPT, st);
    }
    need = padding ? (input_length / BS + 1U) * BS : input_length;
    if ((!padding && (input_length % BS) != 0) || output_size < need) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (mode != TI_DTHE_AES_ECB) {
        memcpy(ivw, iv, 16);
    }
    {
        size_t nfull = input_length & ~(size_t) (BS - 1U);
        int rc = 0;
        if (nfull != 0) {
            rc = ti_dthe_aes_xcrypt(key, key_length, mode, 1, ivw, input, output, nfull);
        }
        if (rc == 0 && padding) {
            uint8_t last[16];
            size_t rem = input_length - nfull;
            memcpy(last, input + nfull, rem);
            memset(last + rem, (int) (BS - rem), BS - rem);
            rc = ti_dthe_aes_xcrypt(key, key_length, mode, 1, ivw, last, output + nfull, BS);
            mbedtls_platform_zeroize(last, sizeof(last));
        }
        st = hw_status(rc);
    }
    mbedtls_platform_zeroize(ivw, sizeof(ivw));
    if (st == PSA_SUCCESS) { *output_length = need; }
    TI_PSA_RET(CIPHER_ENCRYPT, st);
#else
    (void) attributes; (void) key; (void) key_length; (void) alg; (void) iv; (void) iv_length; (void) input;
    (void) input_length; (void) output; (void) output_size; (void) output_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_cipher_decrypt(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_length, psa_algorithm_t alg,
                                   const uint8_t *input, size_t input_length, uint8_t *output, size_t output_size,
                                   size_t *output_length)
{
    TI_PSA_STAT_CALL(CIPHER_DECRYPT);
#if TI_PSA_DRV_AES
    int mode, padding;
    uint8_t ivw[16];
    psa_status_t st = PSA_SUCCESS;
    const uint8_t *ct = input;
    size_t ct_len = input_length;

    if (!cipher_supported(attributes, key_length, alg, &mode, &padding)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (mode != TI_DTHE_AES_ECB) {
        if (input_length <= 16) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        memcpy(ivw, input, 16);          /* the IV precedes the ciphertext */
        ct = input + 16;
        ct_len = input_length - 16;
    }
    if (mode == TI_DTHE_AES_CTR) {
        uint8_t ks[16], off = 0;
        if (output_size < ct_len) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        st = hw_status(ti_dthe_aes_ctr(key, key_length, ivw, ks, &off, ct, output, ct_len));
        mbedtls_platform_zeroize(ks, sizeof(ks));
        mbedtls_platform_zeroize(ivw, sizeof(ivw));
        if (st == PSA_SUCCESS) { *output_length = ct_len; }
        TI_PSA_RET(CIPHER_DECRYPT, st);
    }
    if (ct_len == 0 || (ct_len % BS) != 0 || output_size < ct_len) {
        mbedtls_platform_zeroize(ivw, sizeof(ivw));
        return PSA_ERROR_NOT_SUPPORTED;
    }
    st = hw_status(ti_dthe_aes_xcrypt(key, key_length, mode, 0, ivw, ct, output, ct_len));
    mbedtls_platform_zeroize(ivw, sizeof(ivw));
    if (st == PSA_SUCCESS) {
        if (padding) {
            size_t bad, pad = pkcs7_unpad(output + ct_len - BS, &bad);
            if (bad) {
                mbedtls_platform_zeroize(output, ct_len);
                st = PSA_ERROR_INVALID_PADDING;
            } else {
                *output_length = ct_len - pad;
            }
        } else {
            *output_length = ct_len;
        }
    }
    TI_PSA_RET(CIPHER_DECRYPT, st);
#else
    (void) attributes; (void) key; (void) key_length; (void) alg; (void) input; (void) input_length; (void) output;
    (void) output_size; (void) output_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

/* ---- multi-step --------------------------------------------------------------------------------------------------------- */

#if TI_PSA_DRV_AES
static psa_status_t setup(ti_psa_cipher_operation_t *op, const psa_key_attributes_t *attributes, const uint8_t *key,
                          size_t key_length, psa_algorithm_t alg, int encrypt)
{
    int mode, padding;
    if (!cipher_supported(attributes, key_length, alg, &mode, &padding)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    memset(op, 0, sizeof(*op));
    op->hw = 1;
    op->mode = (uint8_t) mode;
    op->encrypt = (uint8_t) encrypt;
    op->key_len = (uint8_t) key_length;
    op->padding = (uint8_t) padding;
    op->iv_len = (mode == TI_DTHE_AES_ECB) ? 0 : 16;
    op->iv_set = (mode == TI_DTHE_AES_ECB);
    memcpy(op->key, key, key_length);
    return PSA_SUCCESS;
}
#endif

psa_status_t ti_psa_cipher_encrypt_setup(ti_psa_cipher_operation_t *operation, const psa_key_attributes_t *attributes,
                                         const uint8_t *key, size_t key_length, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(CIPHER_ENCRYPT_SETUP);
#if TI_PSA_DRV_AES
    TI_PSA_RET(CIPHER_ENCRYPT_SETUP, setup(operation, attributes, key, key_length, alg, 1));
#else
    (void) operation; (void) attributes; (void) key; (void) key_length; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_cipher_decrypt_setup(ti_psa_cipher_operation_t *operation, const psa_key_attributes_t *attributes,
                                         const uint8_t *key, size_t key_length, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(CIPHER_DECRYPT_SETUP);
#if TI_PSA_DRV_AES
    TI_PSA_RET(CIPHER_DECRYPT_SETUP, setup(operation, attributes, key, key_length, alg, 0));
#else
    (void) operation; (void) attributes; (void) key; (void) key_length; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_cipher_set_iv(ti_psa_cipher_operation_t *operation, const uint8_t *iv, size_t iv_length)
{
    TI_PSA_STAT_CALL(CIPHER_SET_IV);
    if (iv_length != operation->iv_len || operation->iv_len == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memcpy(operation->iv, iv, 16);
    operation->iv_set = 1;
    TI_PSA_STAT_HW(CIPHER_SET_IV);
    return PSA_SUCCESS;
}

psa_status_t ti_psa_cipher_update(ti_psa_cipher_operation_t *operation, const uint8_t *input, size_t input_length,
                                  uint8_t *output, size_t output_size, size_t *output_length)
{
    TI_PSA_STAT_CALL(CIPHER_UPDATE);
#if TI_PSA_DRV_AES
    psa_status_t st = PSA_SUCCESS;
    size_t total, keep, nproc, produced = 0;
    const int dec_padded = (!operation->encrypt && operation->padding);

    *output_length = 0;
    if (operation->mode == TI_DTHE_AES_CTR) {
        if (output_size < input_length) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        if (input_length != 0) {
            st = hw_status(ti_dthe_aes_ctr(operation->key, operation->key_len, operation->iv, operation->buf, &operation->buf_len,
                                     input, output, input_length));
            if (st == PSA_SUCCESS) { *output_length = input_length; }
        }
        TI_PSA_RET(CIPHER_UPDATE, st);
    }
    total = (size_t) operation->buf_len + input_length;
    if (output_size < (total / BS) * BS) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    keep = total % BS;
    if (dec_padded && keep == 0 && total != 0) {
        keep = BS;                       /* the last block of a padded decryption waits for finish() */
    }
    nproc = total - keep;
    if (nproc != 0) {
        const int enc = operation->encrypt;
        uint8_t *iv = (operation->mode == TI_DTHE_AES_CBC) ? operation->iv : NULL;
        uint8_t dummy[16];
        if (operation->buf_len != 0 || input_length == 0) {
            /* the held block (completed with the first input bytes) */
            size_t take = BS - operation->buf_len;
            if (take > input_length) { take = input_length; }
            memcpy(operation->buf + operation->buf_len, input, take);
            if (ti_dthe_aes_xcrypt(operation->key, operation->key_len, operation->mode, enc, iv != NULL ? iv : dummy,
                                   operation->buf, output, BS) != 0) {
                st = PSA_ERROR_HARDWARE_FAILURE;
            } else {
                output += BS; produced += BS; input += take; input_length -= take; nproc -= BS; operation->buf_len = 0;
            }
        }
        if (st == PSA_SUCCESS && nproc != 0) {
            if (ti_dthe_aes_xcrypt(operation->key, operation->key_len, operation->mode, enc, iv != NULL ? iv : dummy,
                                   input, output, nproc) != 0) {
                st = PSA_ERROR_HARDWARE_FAILURE;
            } else {
                produced += nproc; input += nproc; input_length -= nproc;
            }
        }
        if (st != PSA_SUCCESS) {
            TI_PSA_RET(CIPHER_UPDATE, st);
        }
    }
    /* keep the tail */
    memcpy(operation->buf + operation->buf_len, input, input_length);
    operation->buf_len = (uint8_t) (operation->buf_len + input_length);
    *output_length = produced;
    TI_PSA_RET(CIPHER_UPDATE, st);
#else
    (void) operation; (void) input; (void) input_length; (void) output; (void) output_size; (void) output_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_cipher_finish(ti_psa_cipher_operation_t *operation, uint8_t *output, size_t output_size, size_t *output_length)
{
    TI_PSA_STAT_CALL(CIPHER_FINISH);
#if TI_PSA_DRV_AES
    psa_status_t st = PSA_SUCCESS;
    *output_length = 0;
    if (operation->mode == TI_DTHE_AES_CTR) {
        TI_PSA_RET(CIPHER_FINISH, PSA_SUCCESS);
    }
    if (!operation->padding) {
        st = operation->buf_len != 0 ? PSA_ERROR_INVALID_ARGUMENT : PSA_SUCCESS;
        TI_PSA_RET(CIPHER_FINISH, st);
    }
    if (operation->encrypt) {
        uint8_t blk[16];
        if (output_size < BS) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        memcpy(blk, operation->buf, operation->buf_len);
        memset(blk + operation->buf_len, (int) (BS - operation->buf_len), BS - operation->buf_len);
        st = hw_status(ti_dthe_aes_xcrypt(operation->key, operation->key_len, TI_DTHE_AES_CBC, 1, operation->iv, blk, output, BS));
        mbedtls_platform_zeroize(blk, sizeof(blk));
        if (st == PSA_SUCCESS) { *output_length = BS; }
    } else {
        uint8_t blk[16];
        size_t bad, pad;
        if (operation->buf_len != BS) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        st = hw_status(ti_dthe_aes_xcrypt(operation->key, operation->key_len, TI_DTHE_AES_CBC, 0, operation->iv, operation->buf, blk, BS));
        if (st == PSA_SUCCESS) {
            pad = pkcs7_unpad(blk, &bad);
            if (bad) {
                st = PSA_ERROR_INVALID_PADDING;
            } else if (output_size < BS - pad) {
                st = PSA_ERROR_BUFFER_TOO_SMALL;
            } else {
                memcpy(output, blk, BS - pad);
                *output_length = BS - pad;
            }
        }
        mbedtls_platform_zeroize(blk, sizeof(blk));
    }
    TI_PSA_RET(CIPHER_FINISH, st);
#else
    (void) operation; (void) output; (void) output_size; (void) output_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_cipher_abort(ti_psa_cipher_operation_t *operation)
{
    TI_PSA_STAT_CALL(CIPHER_ABORT);
    mbedtls_platform_zeroize(operation, sizeof(*operation));
    TI_PSA_STAT_HW(CIPHER_ABORT);
    return PSA_SUCCESS;
}
