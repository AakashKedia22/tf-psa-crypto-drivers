/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver, MAC entry points.  One-shot AES-CMAC on the DTHE AES engine (CBC-MAC over all but the last block on the hardware,
 * the final block with the subkey through one hardware CBC block).
 *
 * Multi-step CMAC (TI_PSA_DRV_CMAC_MULTI): the operation context holds the key, a software AES key schedule, the CBC chaining value (the CBC-MAC
 * of everything consumed so far) and 1..16 buffered bytes (the last block is held back until finish, which needs it for K1 / K2).  The
 * hardware / software choice of the operation is made at setup (AES keys with CMAC, full or truncated 4..16, are taken; HMAC and other
 * keys answer PSA_ERROR_NOT_SUPPORTED); inside the operation every update is routed on its own: whole blocks of an update of at least
 * TI_PSA_MULTI_HW_MIN bytes go to the DTHE in ONE ti_dthe_aes_xcrypt call (CBC, output discarded: the engine takes its lock, loads key and
 * IV = chaining value, runs, writes the new chaining value back, clears the key and unlocks), shorter updates and the single blocks
 * (held block, subkeys, last block) run on the software AES with the same chaining value.  Nothing is held on the engine between calls.
 */
#include <string.h>
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS   /* the software AES of the builtin library (key schedule) */
#include "psa/crypto.h"
#include "mbedtls/private/aes.h"
#include "mbedtls/platform_util.h"
#include "psa_driver/ti_psa_int.h"
#include "psa_driver/ti_psa_dthe.h"

#if TI_PSA_DRV_CMAC || TI_PSA_DRV_CMAC_MULTI
/* doubling in GF(2^128) (big endian) */
static void dbl(uint8_t out[16], const uint8_t in[16])
{
    uint8_t carry = (uint8_t) (in[0] >> 7);
    for (int i = 0; i < 15; i++) { out[i] = (uint8_t) ((in[i] << 1) | (in[i + 1] >> 7)); }
    out[15] = (uint8_t) ((in[15] << 1) ^ (carry ? 0x87 : 0x00));
}

#endif
#if TI_PSA_DRV_CMAC
static int cmac(const uint8_t *key, size_t klen, const uint8_t *in, size_t len, uint8_t out[16])
{
    uint8_t l[16] = { 0 }, k1[16], k2[16], iv[16] = { 0 }, last[16];
    size_t nblk = (len + 15U) / 16U, nbody;
    int rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_ECB, 1, NULL, l, l, 16);
    if (rc != 0) { return rc; }
    dbl(k1, l);
    dbl(k2, k1);
    if (nblk == 0) { nblk = 1; }
    nbody = nblk - 1;                       /* blocks before the last one */
    if (nbody != 0) {
        rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, in, NULL, nbody * 16U);
    }
    if (rc == 0) {
        size_t rem = len - nbody * 16U;
        if (len != 0 && rem == 16) {
            for (int i = 0; i < 16; i++) { last[i] = (uint8_t) (in[nbody * 16U + i] ^ k1[i]); }
        } else {
            memset(last, 0, 16);
            memcpy(last, in + nbody * 16U, rem);
            last[rem] = 0x80;
            for (int i = 0; i < 16; i++) { last[i] ^= k2[i]; }
        }
        rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, last, out, 16);
    }
    mbedtls_platform_zeroize(l, sizeof(l)); mbedtls_platform_zeroize(k1, sizeof(k1)); mbedtls_platform_zeroize(k2, sizeof(k2));
    mbedtls_platform_zeroize(iv, sizeof(iv)); mbedtls_platform_zeroize(last, sizeof(last));
    return rc;
}
#endif

#if TI_PSA_DRV_CMAC_MULTI
_Static_assert(sizeof(mbedtls_aes_context) <= sizeof(((ti_psa_mac_operation_t *) 0)->swks), "software AES context does not fit");
static mbedtls_aes_context *swk(ti_psa_mac_operation_t *op) { return (mbedtls_aes_context *) (void *) op->swks; }

/* state = E(state ^ block) on the software AES, one block at a time */
static int cm_cbc_sw(ti_psa_mac_operation_t *op, const uint8_t *in, size_t len)
{
    uint8_t x[16];
    for (; len != 0; len -= 16, in += 16) {
        ti_xor16(x, op->state, in);
        if (mbedtls_aes_crypt_ecb(swk(op), MBEDTLS_AES_ENCRYPT, x, op->state) != 0) { return -1; }
    }
    return 0;
}

/* whole blocks: one engine pass (the update is at least TI_PSA_MULTI_HW_MIN bytes) or the software AES */
static int cm_cbc(ti_psa_mac_operation_t *op, const uint8_t *in, size_t len, int route)
{
    if (route) {
        TI_PSA_STAT_HW(CMAC_MULTI);
        return ti_dthe_aes_xcrypt(op->key, op->key_len, TI_DTHE_AES_CBC, 1, op->state, in, NULL, len);
    }
    TI_PSA_STAT_HW(CMAC_MULTI_SW);
    return cm_cbc_sw(op, in, len);
}

static psa_status_t cmac_multi_setup(ti_psa_mac_operation_t *op, const psa_key_attributes_t *attributes, const uint8_t *key,
                                     size_t key_length, psa_algorithm_t alg, int verify)
{
    size_t want;
    if (PSA_ALG_FULL_LENGTH_MAC(alg) != PSA_ALG_CMAC || psa_get_key_type(attributes) != PSA_KEY_TYPE_AES ||
        (key_length != 16 && key_length != 24 && key_length != 32)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    want = PSA_MAC_TRUNCATED_LENGTH(alg);
    if (want == 0) { want = 16; }
    if (want > 16 || want < 4) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    memset(op, 0, sizeof(*op));
    mbedtls_aes_init(swk(op));
    if (mbedtls_aes_setkey_enc(swk(op), key, (unsigned) key_length * 8U) != 0) {
        mbedtls_platform_zeroize(op, sizeof(*op));
        return PSA_ERROR_NOT_SUPPORTED;
    }
    op->hw = 1;
    op->alg = TI_PSA_MAC_CMAC;
    op->verify = (uint8_t) verify;
    op->key_len = (uint8_t) key_length;
    op->mac_len = (uint8_t) want;
    memcpy(op->key, key, key_length);
    TI_PSA_STAT_CALL(CMAC_MULTI);
    return PSA_SUCCESS;
}

static psa_status_t cmac_multi_update(ti_psa_mac_operation_t *op, const uint8_t *input, size_t input_length)
{
    size_t total, keep, proc;
    int route = input_length >= TI_PSA_MULTI_HW_MIN;
    if (!op->hw || op->alg != TI_PSA_MAC_CMAC) {
        return PSA_ERROR_BAD_STATE;
    }
    if (input_length == 0) {
        return PSA_SUCCESS;
    }
    total = (size_t) op->buf_len + input_length;
    if (total <= 16U) {                                    /* the last block stays for finish */
        memcpy(op->buf + op->buf_len, input, input_length);
        op->buf_len = (uint8_t) total;
        return PSA_SUCCESS;
    }
    keep = (total & 15U) != 0U ? (total & 15U) : 16U;
    proc = total - keep;                                    /* whole blocks to absorb now */
    if (op->buf_len != 0) {                                 /* the held block, completed with input, in software */
        size_t need = 16U - op->buf_len;
        memcpy(op->buf + op->buf_len, input, need);
        if (cm_cbc_sw(op, op->buf, 16) != 0) { return PSA_ERROR_HARDWARE_FAILURE; }
        input += need; input_length -= need; proc -= 16U;
        op->buf_len = 0;
    }
    if (proc != 0) {
        if (cm_cbc(op, input, proc, route) != 0) { return PSA_ERROR_HARDWARE_FAILURE; }
        input += proc; input_length -= proc;
    }
    memcpy(op->buf, input, input_length);
    op->buf_len = (uint8_t) input_length;
    return PSA_SUCCESS;
}

/* full 16 byte CMAC into out (single block work: software AES) */
static psa_status_t cmac_multi_finish_value(ti_psa_mac_operation_t *op, uint8_t out[16])
{
    uint8_t l[16] = { 0 }, k1[16], k2[16], last[16];
    psa_status_t st = PSA_SUCCESS;
    if (mbedtls_aes_crypt_ecb(swk(op), MBEDTLS_AES_ENCRYPT, l, l) != 0) {
        st = PSA_ERROR_HARDWARE_FAILURE;
        goto done;
    }
    dbl(k1, l);
    dbl(k2, k1);
    if (op->buf_len == 16U) {
        for (int i = 0; i < 16; i++) { last[i] = (uint8_t) (op->buf[i] ^ k1[i]); }
    } else {
        memset(last, 0, 16);
        memcpy(last, op->buf, op->buf_len);
        last[op->buf_len] = 0x80;
        for (int i = 0; i < 16; i++) { last[i] ^= k2[i]; }
    }
    if (cm_cbc_sw(op, last, 16) != 0) {
        st = PSA_ERROR_HARDWARE_FAILURE;
    } else {
        memcpy(out, op->state, 16);
    }
done:
    mbedtls_platform_zeroize(l, sizeof(l)); mbedtls_platform_zeroize(k1, sizeof(k1)); mbedtls_platform_zeroize(k2, sizeof(k2));
    mbedtls_platform_zeroize(last, sizeof(last));
    return st;
}
#endif /* TI_PSA_DRV_CMAC_MULTI */

psa_status_t ti_psa_mac_compute(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                psa_algorithm_t alg, const uint8_t *input, size_t input_length, uint8_t *mac, size_t mac_size,
                                size_t *mac_length)
{
    TI_PSA_STAT_CALL(MAC_COMPUTE);
#if TI_PSA_DRV_CMAC
    if (PSA_ALG_FULL_LENGTH_MAC(alg) == PSA_ALG_CMAC && psa_get_key_type(attributes) == PSA_KEY_TYPE_AES &&
        (key_buffer_size == 16 || key_buffer_size == 24 || key_buffer_size == 32)) {
        size_t want = PSA_MAC_TRUNCATED_LENGTH(alg);
        uint8_t full[16];
        int rc;
        if (want == 0) { want = 16; }
        if (want > 16 || want < 4 || mac_size < want) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        rc = cmac(key_buffer, key_buffer_size, input, input_length, full);
        if (rc != 0) {
            mbedtls_platform_zeroize(full, sizeof(full));
            TI_PSA_RET(MAC_COMPUTE, PSA_ERROR_HARDWARE_FAILURE);
        }
        memcpy(mac, full, want);
        *mac_length = want;
        mbedtls_platform_zeroize(full, sizeof(full));
        TI_PSA_RET(MAC_COMPUTE, PSA_SUCCESS);
    }
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg; (void) input; (void) input_length; (void) mac;
    (void) mac_size; (void) mac_length;
#endif
    return PSA_ERROR_NOT_SUPPORTED;
}

/* ---- multi-step ---------------------------------------------------------------------------------------------------------- */

psa_status_t ti_psa_mac_sign_setup(ti_psa_mac_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer,
                                   size_t key_buffer_size, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(MAC_SIGN_SETUP);
#if TI_PSA_DRV_CMAC_MULTI
    return cmac_multi_setup(operation, attributes, key_buffer, key_buffer_size, alg, 0);
#else
    (void) operation; (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_mac_verify_setup(ti_psa_mac_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer,
                                     size_t key_buffer_size, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(MAC_VERIFY_SETUP);
#if TI_PSA_DRV_CMAC_MULTI
    return cmac_multi_setup(operation, attributes, key_buffer, key_buffer_size, alg, 1);
#else
    (void) operation; (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_mac_update(ti_psa_mac_operation_t *operation, const uint8_t *input, size_t input_length)
{
    TI_PSA_STAT_CALL(MAC_UPDATE);
#if TI_PSA_DRV_CMAC_MULTI
    return cmac_multi_update(operation, input, input_length);
#else
    (void) operation; (void) input; (void) input_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_mac_sign_finish(ti_psa_mac_operation_t *operation, uint8_t *mac, size_t mac_size, size_t *mac_length)
{
    TI_PSA_STAT_CALL(MAC_SIGN_FINISH);
#if TI_PSA_DRV_CMAC_MULTI
    uint8_t full[16];
    psa_status_t st;
    if (!operation->hw || operation->alg != TI_PSA_MAC_CMAC || operation->verify) {
        return PSA_ERROR_BAD_STATE;
    }
    if (mac_size < operation->mac_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    st = cmac_multi_finish_value(operation, full);
    if (st == PSA_SUCCESS) {
        memcpy(mac, full, operation->mac_len);
        *mac_length = operation->mac_len;
    }
    mbedtls_platform_zeroize(full, sizeof(full));
    TI_PSA_RET(MAC_SIGN_FINISH, st);
#else
    (void) operation; (void) mac; (void) mac_size; (void) mac_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_mac_verify_finish(ti_psa_mac_operation_t *operation, const uint8_t *mac, size_t mac_length)
{
    TI_PSA_STAT_CALL(MAC_VERIFY_FINISH);
#if TI_PSA_DRV_CMAC_MULTI
    uint8_t full[16];
    psa_status_t st;
    unsigned d = 0;
    if (!operation->hw || operation->alg != TI_PSA_MAC_CMAC || !operation->verify) {
        return PSA_ERROR_BAD_STATE;
    }
    if (mac_length > 16U) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    st = cmac_multi_finish_value(operation, full);
    if (st == PSA_SUCCESS) {
        /* constant time: no early exit (same as mbedtls_ct_memcmp) */
        for (size_t i = 0; i < mac_length; i++) { d |= (unsigned) (full[i] ^ mac[i]); }
        if (d != 0U) { st = PSA_ERROR_INVALID_SIGNATURE; }
    }
    mbedtls_platform_zeroize(full, sizeof(full));
    TI_PSA_RET(MAC_VERIFY_FINISH, st);
#else
    (void) operation; (void) mac; (void) mac_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_mac_abort(ti_psa_mac_operation_t *operation)
{
    TI_PSA_STAT_CALL(MAC_ABORT);
    mbedtls_platform_zeroize(operation, sizeof(*operation));
    TI_PSA_STAT_HW(MAC_ABORT);
    return PSA_SUCCESS;
}
