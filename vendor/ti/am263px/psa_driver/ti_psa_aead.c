/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver, AEAD entry points: one-shot AES-GCM and AES-CCM on the DTHE AES engine (the counter / CBC-MAC / single block
 * encryptions run on the hardware; GHASH is software, a 4 bit table as in the builtin code).  The GHASH table method follows the
 * Mbed TLS 2.x gcm.c (Apache-2.0 OR GPL-2.0-or-later).
 *
 * Multi-step AEAD (TI_PSA_DRV_CCM_MULTI / TI_PSA_DRV_GCM_MULTI): see the section at the end of the file.  Hardware or software is
 * decided at setup; once set up on the hardware the operation stays there.  Only the well formed cases run on the hardware; everything
 * else answers PSA_ERROR_NOT_SUPPORTED so that the builtin software gives the specified result or error.
 */
#include <string.h>
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS   /* the software AES of the builtin library (key schedule) */
#include "psa/crypto.h"
#include "mbedtls/private/aes.h"
#include "mbedtls/platform_util.h"
#include "psa_driver/ti_psa_int.h"
#include "psa_driver/ti_psa_dthe.h"


#if TI_PSA_DRV_GCM || TI_PSA_DRV_CCM || TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI

static void be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t) (v >> 24); p[1] = (uint8_t) (v >> 16); p[2] = (uint8_t) (v >> 8); p[3] = (uint8_t) v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3]; }

/* constant time compare, 0 when equal */
static unsigned ct_diff(const uint8_t *a, const uint8_t *b, size_t n)
{
    unsigned d = 0;
    for (size_t i = 0; i < n; i++) { d |= (unsigned) (a[i] ^ b[i]); }
    return d;
}

static int aes_block(const uint8_t *key, size_t klen, const uint8_t in[16], uint8_t out[16])
{
    return ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_ECB, 1, NULL, in, out, 16);
}

/* split the algorithm: 0 = not ours; *base = GCM / CCM, *tag = tag length */
static int aead_decode(const psa_key_attributes_t *attributes, size_t key_length, psa_algorithm_t alg, psa_algorithm_t *base, size_t *tag)
{
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_AES || (key_length != 16 && key_length != 24 && key_length != 32)) {
        return 0;
    }
    *base = PSA_ALG_AEAD_WITH_SHORTENED_TAG(alg, 0);
    *tag = PSA_ALG_AEAD_GET_TAG_LENGTH(alg);
    return 1;
}
#endif

#if TI_PSA_DRV_GCM || TI_PSA_DRV_GCM_MULTI
/* ---- GCM ---------------------------------------------------------------------------------------------------------------- */
static const uint64_t last4[16] = {
    0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
    0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0
};

typedef struct { uint64_t hh[16], hl[16]; } ghash_t;

static void ghash_init(ghash_t *g, const uint8_t h[16])
{
    uint64_t vh = ((uint64_t) get32(h) << 32) | get32(h + 4);
    uint64_t vl = ((uint64_t) get32(h + 8) << 32) | get32(h + 12);
    int i, j;
    g->hl[8] = vl;
    g->hh[8] = vh;
    g->hh[0] = 0;
    g->hl[0] = 0;
    for (i = 4; i > 0; i >>= 1) {
        uint32_t t = (uint32_t) (vl & 1U) * 0xe1000000U;
        vl = (vh << 63) | (vl >> 1);
        vh = (vh >> 1) ^ ((uint64_t) t << 32);
        g->hl[i] = vl;
        g->hh[i] = vh;
    }
    for (i = 2; i < 16; i <<= 1) {
        uint64_t *hil = g->hl + i, *hih = g->hh + i;
        vh = *hih;
        vl = *hil;
        for (j = 1; j < i; j++) {
            hih[j] = vh ^ g->hh[j];
            hil[j] = vl ^ g->hl[j];
        }
    }
}

/* y = (y ^ x) * H */
static void ghash_mult(const ghash_t *g, uint8_t y[16], const uint8_t x[16])
{
    uint8_t b[16];
    uint64_t zh, zl;
    unsigned char lo, hi, rem;
    int i;
    ti_xor16(b, y, x);
    lo = b[15] & 0xf;
    zh = g->hh[lo];
    zl = g->hl[lo];
    for (i = 15; i >= 0; i--) {
        lo = b[i] & 0xf;
        hi = (b[i] >> 4) & 0xf;
        if (i != 15) {
            rem = (unsigned char) zl & 0xf;
            zl = (zh << 60) | (zl >> 4);
            zh = zh >> 4;
            zh ^= last4[rem] << 48;
            zh ^= g->hh[lo];
            zl ^= g->hl[lo];
        }
        rem = (unsigned char) zl & 0xf;
        zl = (zh << 60) | (zl >> 4);
        zh = zh >> 4;
        zh ^= last4[rem] << 48;
        zh ^= g->hh[hi];
        zl ^= g->hl[hi];
    }
    be32(y, (uint32_t) (zh >> 32)); be32(y + 4, (uint32_t) zh); be32(y + 8, (uint32_t) (zl >> 32)); be32(y + 12, (uint32_t) zl);
    /* b = accumulator ^ data block: derived from public data (ciphertext, AD) and the GHASH accumulator, kept in the context that is zeroized at the end */
}

static void ghash_update(const ghash_t *g, uint8_t y[16], const uint8_t *data, size_t len)
{
    while (len >= 16) {
        ghash_mult(g, y, data);
        data += 16; len -= 16;
    }
    if (len != 0) {
        uint8_t blk[16] = { 0 };
        memcpy(blk, data, len);
        ghash_mult(g, y, blk);
    }
}

/* tag (16 bytes, full) over AD and ciphertext; nonce is 12 bytes.  0 or -1 */
static int gcm_tag(const uint8_t *key, size_t klen, const uint8_t nonce[12], const uint8_t *ad, size_t adl,
                   const uint8_t *ct, size_t ctl, uint8_t tag[16])
{
    ghash_t g;
    uint8_t h[16] = { 0 }, y[16] = { 0 }, lenblk[16], j0[16];
    int rc;
    rc = aes_block(key, klen, h, h);
    if (rc != 0) { return rc; }
    ghash_init(&g, h);
    ghash_update(&g, y, ad, adl);
    ghash_update(&g, y, ct, ctl);
    be32(lenblk, (uint32_t) ((uint64_t) adl * 8U >> 32)); be32(lenblk + 4, (uint32_t) ((uint64_t) adl * 8U));
    be32(lenblk + 8, (uint32_t) ((uint64_t) ctl * 8U >> 32)); be32(lenblk + 12, (uint32_t) ((uint64_t) ctl * 8U));
    ghash_mult(&g, y, lenblk);
    memcpy(j0, nonce, 12); be32(j0 + 12, 1U);
    rc = aes_block(key, klen, j0, j0);
    if (rc == 0) {
        for (int i = 0; i < 16; i++) { tag[i] = (uint8_t) (y[i] ^ j0[i]); }
    }
    mbedtls_platform_zeroize(&g, sizeof(g));
    mbedtls_platform_zeroize(h, sizeof(h));
    mbedtls_platform_zeroize(y, sizeof(y));
    return rc;
}

static int gcm_ctr(const uint8_t *key, size_t klen, const uint8_t nonce[12], const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ctr[16], ks[16], off = 0;
    int rc;
    if (len == 0) { return 0; }
    memcpy(ctr, nonce, 12); be32(ctr + 12, 2U);
    rc = ti_dthe_aes_ctr(key, klen, ctr, ks, &off, in, out, len);
    mbedtls_platform_zeroize(ks, sizeof(ks));
    return rc;
}
#endif /* TI_PSA_DRV_GCM || TI_PSA_DRV_GCM_MULTI */

#if TI_PSA_DRV_CCM
/* ---- CCM ---------------------------------------------------------------------------------------------------------------- */
/* CBC-MAC of B0 | encoded AD | message (RFC 3610), full 16 byte value into mac */
static int ccm_mac(const uint8_t *key, size_t klen, const uint8_t *nonce, size_t nlen, size_t tlen, const uint8_t *ad, size_t adl,
                   const uint8_t *msg, size_t ml, uint8_t mac[16])
{
    uint8_t iv[16] = { 0 }, blk[16];
    size_t L = 15 - nlen, i;
    int rc;
    blk[0] = (uint8_t) ((adl != 0 ? 0x40 : 0) | (((tlen - 2) / 2) << 3) | (L - 1));
    memcpy(blk + 1, nonce, nlen);
    for (i = 0; i < L; i++) { blk[15 - i] = (uint8_t) (ml >> (8 * i)); }
    rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, blk, NULL, 16);
    if (rc == 0 && adl != 0) {
        size_t first = adl < 14 ? adl : 14;
        memset(blk, 0, 16);
        blk[0] = (uint8_t) (adl >> 8); blk[1] = (uint8_t) adl;
        memcpy(blk + 2, ad, first);
        rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, blk, NULL, 16);
        ad += first; adl -= first;
        if (rc == 0 && adl >= 16) {
            size_t nb = adl & ~(size_t) 15;
            rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, ad, NULL, nb);
            ad += nb; adl -= nb;
        }
        if (rc == 0 && adl != 0) {
            memset(blk, 0, 16);
            memcpy(blk, ad, adl);
            rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, blk, NULL, 16);
        }
    }
    if (rc == 0 && ml >= 16) {
        size_t nb = ml & ~(size_t) 15;
        rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, msg, NULL, nb);
        msg += nb; ml -= nb;
    }
    if (rc == 0 && ml != 0) {
        memset(blk, 0, 16);
        memcpy(blk, msg, ml);
        rc = ti_dthe_aes_xcrypt(key, klen, TI_DTHE_AES_CBC, 1, iv, blk, NULL, 16);
    }
    if (rc == 0) { memcpy(mac, iv, 16); }
    mbedtls_platform_zeroize(iv, sizeof(iv));
    return rc;
}

/* counter blocks A_i: flags | nonce | i (L bytes) ; A_0 gives S_0 (tag mask), data starts at A_1 */
static int ccm_ctr(const uint8_t *key, size_t klen, const uint8_t *nonce, size_t nlen, const uint8_t *in, uint8_t *out, size_t len,
                   uint8_t s0[16])
{
    uint8_t ctr[16] = { 0 }, ks[16], off = 0;
    size_t L = 15 - nlen;
    int rc;
    ctr[0] = (uint8_t) (L - 1);
    memcpy(ctr + 1, nonce, nlen);
    rc = aes_block(key, klen, ctr, s0);                    /* A_0 */
    if (rc == 0 && len != 0) {
        ctr[15] = 1;
        rc = ti_dthe_aes_ctr(key, klen, ctr, ks, &off, in, out, len);
    }
    mbedtls_platform_zeroize(ks, sizeof(ks));
    return rc;
}
#endif /* TI_PSA_DRV_CCM */

psa_status_t ti_psa_aead_encrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                 psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_length, const uint8_t *additional_data,
                                 size_t additional_data_length, const uint8_t *plaintext, size_t plaintext_length,
                                 uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length)
{
    TI_PSA_STAT_CALL(AEAD_ENCRYPT);
#if TI_PSA_DRV_GCM || TI_PSA_DRV_CCM
    psa_algorithm_t base;
    size_t tlen;
    uint8_t tag[16];
    int rc = 0;

    if (!aead_decode(attributes, key_buffer_size, alg, &base, &tlen) || ciphertext_size < plaintext_length + tlen) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#if TI_PSA_DRV_GCM
    if (base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 0)) {
        if (nonce_length != 12 || tlen < 4 || tlen > 16 || (tlen != 4 && tlen != 8 && tlen < 12)) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        rc = gcm_ctr(key_buffer, key_buffer_size, nonce, plaintext, ciphertext, plaintext_length);
        if (rc == 0) {
            rc = gcm_tag(key_buffer, key_buffer_size, nonce, additional_data, additional_data_length, ciphertext, plaintext_length, tag);
        }
        goto done;
    }
#endif
#if TI_PSA_DRV_CCM
    if (base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 0)) {
        uint8_t s0[16], mac[16];
        size_t L;
        if (nonce_length < 7 || nonce_length > 12 || tlen < 4 || tlen > 16 || (tlen & 1U) || additional_data_length >= 0xFF00U) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        L = 15 - nonce_length;
        if (L < 4 && (uint64_t) plaintext_length >= (1ULL << (8 * L))) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        rc = ccm_mac(key_buffer, key_buffer_size, nonce, nonce_length, tlen, additional_data, additional_data_length, plaintext,
                     plaintext_length, mac);
        if (rc == 0) {
            rc = ccm_ctr(key_buffer, key_buffer_size, nonce, nonce_length, plaintext, ciphertext, plaintext_length, s0);
        }
        if (rc == 0) {
            for (int i = 0; i < 16; i++) { tag[i] = (uint8_t) (mac[i] ^ s0[i]); }
        }
        mbedtls_platform_zeroize(s0, sizeof(s0));
        mbedtls_platform_zeroize(mac, sizeof(mac));
        goto done;
    }
#endif
    return PSA_ERROR_NOT_SUPPORTED;
done:
    if (rc != 0) {
        mbedtls_platform_zeroize(ciphertext, plaintext_length);
        TI_PSA_RET(AEAD_ENCRYPT, PSA_ERROR_HARDWARE_FAILURE);
    }
    memcpy(ciphertext + plaintext_length, tag, tlen);
    *ciphertext_length = plaintext_length + tlen;
    mbedtls_platform_zeroize(tag, sizeof(tag));
    TI_PSA_RET(AEAD_ENCRYPT, PSA_SUCCESS);
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg; (void) nonce; (void) nonce_length; (void) additional_data;
    (void) additional_data_length; (void) plaintext; (void) plaintext_length; (void) ciphertext; (void) ciphertext_size;
    (void) ciphertext_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_aead_decrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                 psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_length, const uint8_t *additional_data,
                                 size_t additional_data_length, const uint8_t *ciphertext, size_t ciphertext_length,
                                 uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length)
{
    TI_PSA_STAT_CALL(AEAD_DECRYPT);
#if TI_PSA_DRV_GCM || TI_PSA_DRV_CCM
    psa_algorithm_t base;
    size_t tlen, ml;
    uint8_t tag[16];
    int rc = 0;

    if (!aead_decode(attributes, key_buffer_size, alg, &base, &tlen) || ciphertext_length < tlen) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    ml = ciphertext_length - tlen;
    if (plaintext_size < ml) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#if TI_PSA_DRV_GCM
    if (base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 0)) {
        if (nonce_length != 12 || tlen < 4 || tlen > 16 || (tlen != 4 && tlen != 8 && tlen < 12)) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        rc = gcm_tag(key_buffer, key_buffer_size, nonce, additional_data, additional_data_length, ciphertext, ml, tag);
        if (rc == 0) {
            if (ct_diff(tag, ciphertext + ml, tlen) != 0) {
                mbedtls_platform_zeroize(tag, sizeof(tag));
                TI_PSA_RET(AEAD_DECRYPT, PSA_ERROR_INVALID_SIGNATURE);
            }
            rc = gcm_ctr(key_buffer, key_buffer_size, nonce, ciphertext, plaintext, ml);
        }
        goto done;
    }
#endif
#if TI_PSA_DRV_CCM
    if (base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 0)) {
        uint8_t s0[16], mac[16];
        size_t L;
        if (nonce_length < 7 || nonce_length > 12 || tlen < 4 || tlen > 16 || (tlen & 1U) || additional_data_length >= 0xFF00U) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        L = 15 - nonce_length;
        if (L < 4 && (uint64_t) ml >= (1ULL << (8 * L))) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        rc = ccm_ctr(key_buffer, key_buffer_size, nonce, nonce_length, ciphertext, plaintext, ml, s0);
        if (rc == 0) {
            rc = ccm_mac(key_buffer, key_buffer_size, nonce, nonce_length, tlen, additional_data, additional_data_length, plaintext, ml, mac);
        }
        if (rc == 0) {
            for (int i = 0; i < 16; i++) { tag[i] = (uint8_t) (mac[i] ^ s0[i]); }
            if (ct_diff(tag, ciphertext + ml, tlen) != 0) {
                mbedtls_platform_zeroize(plaintext, ml);
                rc = 1;
            }
        }
        mbedtls_platform_zeroize(s0, sizeof(s0));
        mbedtls_platform_zeroize(mac, sizeof(mac));
        mbedtls_platform_zeroize(tag, sizeof(tag));
        if (rc == 1) {
            TI_PSA_RET(AEAD_DECRYPT, PSA_ERROR_INVALID_SIGNATURE);
        }
        goto done;
    }
#endif
    return PSA_ERROR_NOT_SUPPORTED;
done:
    mbedtls_platform_zeroize(tag, sizeof(tag));
    if (rc != 0) {
        mbedtls_platform_zeroize(plaintext, ml);
        TI_PSA_RET(AEAD_DECRYPT, PSA_ERROR_HARDWARE_FAILURE);
    }
    *plaintext_length = ml;
    TI_PSA_RET(AEAD_DECRYPT, PSA_SUCCESS);
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg; (void) nonce; (void) nonce_length; (void) additional_data;
    (void) additional_data_length; (void) ciphertext; (void) ciphertext_length; (void) plaintext; (void) plaintext_size;
    (void) plaintext_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

/* ================================================================================================================================ */
/* ---- multi-step AEAD ----------------------------------------------------------------------------------------------------------- */
/*
 * Design.  The operation context (ti_psa_aead_operation_t) keeps the key, a software AES key schedule and the complete streaming state;
 * nothing is kept on the engine between two PSA calls.  Every update is routed on its own: a piece of at least TI_PSA_MULTI_HW_MIN bytes
 * runs its whole blocks on the DTHE (one ti_dthe_aes_xcrypt call: lock, key and IV / counter loaded, state written back, key cleared,
 * unlock), a shorter one runs on the software AES with the same key.  Both work on the same state (CBC-MAC chaining value, counter block,
 * GHASH accumulator, partial blocks), so the result is identical; the operation never leaves this driver.  Single block work (H, E(J0),
 * B0, the tag mask) and the partial blocks at the edges of an update always use the software AES: one engine pass costs more than that.
 * The DTHE AES cannot restore an intermediate GHASH value, so GHASH is software for GCM.
 *   CCM: CBC-MAC and CTR; GCM: CTR (GHASH in software).
 * The in / out buffers of one update may be identical (in place) but must not overlap partially.  The nonce / lengths / AD / body order
 * is enforced by the PSA core before the driver is called; the checks here only repeat what the builtin driver would answer.
 */
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI

#define OV_BAD(in, out, len) ((out) > (in) && (size_t) ((out) - (in)) < (len))

_Static_assert(sizeof(mbedtls_aes_context) <= sizeof(((ti_psa_aead_operation_t *) 0)->swks), "software AES context does not fit");

static mbedtls_aes_context *swk(ti_psa_aead_operation_t *op) { return (mbedtls_aes_context *) (void *) op->swks; }
static int sw_blk(ti_psa_aead_operation_t *op, const uint8_t in[16], uint8_t out[16])
{
    return mbedtls_aes_crypt_ecb(swk(op), MBEDTLS_AES_ENCRYPT, in, out);
}
static void cnt_eng(const ti_psa_aead_operation_t *op) { if (op->mode == TI_PSA_AEAD_CCM) { TI_PSA_STAT_HW(CCM_MULTI); } else { TI_PSA_STAT_HW(GCM_MULTI); } }
static void cnt_sw(const ti_psa_aead_operation_t *op) { if (op->mode == TI_PSA_AEAD_CCM) { TI_PSA_STAT_HW(CCM_MULTI_SW); } else { TI_PSA_STAT_HW(GCM_MULTI_SW); } }

static psa_status_t aead_m_setup(ti_psa_aead_operation_t *op, const psa_key_attributes_t *attributes, const uint8_t *key,
                                 size_t key_length, psa_algorithm_t alg, int encrypt)
{
    psa_algorithm_t base;
    size_t tlen;
    int mode = 0;
    if (!aead_decode(attributes, key_length, alg, &base, &tlen)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#if TI_PSA_DRV_CCM_MULTI
    if (base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 0) && tlen >= 4 && tlen <= 16 && (tlen & 1U) == 0U) {
        mode = TI_PSA_AEAD_CCM;
    }
#endif
#if TI_PSA_DRV_GCM_MULTI
    if (base == PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, 0) && (tlen == 4 || tlen == 8 || (tlen >= 12 && tlen <= 16))) {
        mode = TI_PSA_AEAD_GCM;
    }
#endif
    if (mode == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    memset(op, 0, sizeof(*op));
    mbedtls_aes_init(swk(op));
    if (mbedtls_aes_setkey_enc(swk(op), key, (unsigned) key_length * 8U) != 0) {
        mbedtls_platform_zeroize(op, sizeof(*op));
        return PSA_ERROR_NOT_SUPPORTED;
    }
    op->hw = 1;
    op->mode = (uint8_t) mode;
    op->encrypt = (uint8_t) encrypt;
    op->key_len = (uint8_t) key_length;
    op->tag_len = (uint8_t) tlen;
    op->ks_pos = 16;
    memcpy(op->key, key, key_length);
    if (mode == TI_PSA_AEAD_CCM) { TI_PSA_STAT_CALL(CCM_MULTI); } else { TI_PSA_STAT_CALL(GCM_MULTI); }
    return PSA_SUCCESS;
}

/* counter increment: GCM inc32 (low word only), CCM the whole block as a big endian number (exact for the L byte field) */
static void ctr_inc(uint8_t ctr[16], int gcm)
{
    for (int i = 15; i >= (gcm ? 12 : 0); i--) {
        if (++ctr[i] != 0) { break; }
    }
}

/* AES-CTR keystream (gcm: inc32).  route: the whole blocks of this update go to the engine.  ks[ks_pos..16) is the unused rest of the
 * last keystream block; the tail block of an update is always made by the software AES. */
static int aead_m_ctr(ti_psa_aead_operation_t *op, const uint8_t *in, uint8_t *out, size_t len, int gcm, int route)
{
    size_t nb;
    while (len != 0 && op->ks_pos < 16U) {
        *out++ = (uint8_t) (*in++ ^ op->ks[op->ks_pos++]);
        len--;
    }
    nb = len / 16U;
    if (nb != 0) {
        if (route) {
            while (nb != 0) {
                size_t n = nb;
                uint8_t prefix[12] = { 0 };
                uint32_t c = get32(op->ctr + 12);
                if (gcm) {
                    uint64_t room = 0x100000000ULL - c;          /* blocks before the low word wraps */
                    if ((uint64_t) n > room) { n = (size_t) room; }
                    memcpy(prefix, op->ctr, 12);
                }
                cnt_eng(op);
                if (ti_dthe_aes_xcrypt(op->key, op->key_len, TI_DTHE_AES_CTR, 1, op->ctr, in, out, n * 16U) != 0) { return -1; }
                if (gcm) {                                       /* the engine carried into byte 11: put the prefix back */
                    memcpy(op->ctr, prefix, 12);
                    be32(op->ctr + 12, c + (uint32_t) n);
                }
                in += n * 16U; out += n * 16U; len -= n * 16U; nb -= n;
            }
        } else {
            cnt_sw(op);
            for (; nb != 0; nb--) {
                uint8_t k[16];
                if (sw_blk(op, op->ctr, k) != 0) { return -1; }
                ctr_inc(op->ctr, gcm);
                ti_xor16(out, in, k);
                in += 16; out += 16; len -= 16;
            }
        }
    }
    if (len != 0) {                                              /* partial last block */
        if (sw_blk(op, op->ctr, op->ks) != 0) { return -1; }
        ctr_inc(op->ctr, gcm);
        for (size_t i = 0; i < len; i++) { out[i] = (uint8_t) (in[i] ^ op->ks[i]); }
        op->ks_pos = (uint8_t) len;
    }
    return 0;
}

#if TI_PSA_DRV_CCM_MULTI
/* ---- CCM ---- */
/* mac = E(mac ^ block) on the software AES */
static int ccm_m_cbc_sw(ti_psa_aead_operation_t *op, const uint8_t *data, size_t len)
{
    uint8_t x[16];
    for (; len != 0; len -= 16, data += 16) {
        ti_xor16(x, op->mac, data);
        if (sw_blk(op, x, op->mac) != 0) { return -1; }
    }
    return 0;
}

/* whole blocks of the CBC-MAC stream, routed */
static int ccm_m_blocks(ti_psa_aead_operation_t *op, const uint8_t *data, size_t len, int route)
{
    if (route) {
        cnt_eng(op);
        return ti_dthe_aes_xcrypt(op->key, op->key_len, TI_DTHE_AES_CBC, 1, op->mac, data, NULL, len);
    }
    cnt_sw(op);
    return ccm_m_cbc_sw(op, data, len);
}

/* bytes of the CBC-MAC stream (AD with its length prefix, message): the partial block is completed in software, the whole blocks follow */
static int ccm_m_feed(ti_psa_aead_operation_t *op, const uint8_t *data, size_t len, int route)
{
    size_t whole;
    if (op->buf_len != 0) {
        size_t take = 16U - op->buf_len;
        if (take > len) { take = len; }
        memcpy(op->u.ccm.buf + op->buf_len, data, take);
        op->buf_len = (uint8_t) (op->buf_len + take);
        data += take; len -= take;
        if (op->buf_len < 16U) { return 0; }
        if (ccm_m_cbc_sw(op, op->u.ccm.buf, 16) != 0) { return -1; }
        op->buf_len = 0;
    }
    whole = len & ~(size_t) 15U;
    if (whole != 0) {
        if (ccm_m_blocks(op, data, whole, route) != 0) { return -1; }
        data += whole; len -= whole;
    }
    memcpy(op->u.ccm.buf, data, len);
    op->buf_len = (uint8_t) len;
    return 0;
}

/* zero pad and absorb the partial block */
static int ccm_m_flush(ti_psa_aead_operation_t *op)
{
    int rc = 0;
    if (op->buf_len != 0) {
        memset(op->u.ccm.buf + op->buf_len, 0, 16U - op->buf_len);
        rc = ccm_m_cbc_sw(op, op->u.ccm.buf, 16);
        op->buf_len = 0;
    }
    return rc;
}

/* nonce and lengths are both known: B0 into the CBC-MAC (the checks of mbedtls_ccm_set_lengths / ccm_calculate_first_block) */
static psa_status_t ccm_m_start(ti_psa_aead_operation_t *op)
{
    uint8_t b0[16] = { 0 };
    size_t L = 15U - op->nonce_len, i;
    uint64_t left = op->msg_len;
    int rc;
    for (i = 0; i < L; i++, left >>= 8) {
        b0[15 - i] = (uint8_t) left;
    }
    if (left != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    b0[0] = (uint8_t) ((op->ad_len != 0 ? 0x40 : 0) | (((op->tag_len - 2U) / 2U) << 3) | (L - 1U));
    memcpy(b0 + 1, op->u.ccm.nonce, op->nonce_len);
    rc = sw_blk(op, b0, op->mac);                          /* CBC-MAC starts from a zero chaining value */
    mbedtls_platform_zeroize(b0, sizeof(b0));
    if (rc != 0) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    if (op->ad_len != 0) {
        op->u.ccm.buf[0] = (uint8_t) (op->ad_len >> 8);
        op->u.ccm.buf[1] = (uint8_t) op->ad_len;
        op->buf_len = 2;
    }
    op->flags |= TI_PSA_AF_START;
    return PSA_SUCCESS;
}

static psa_status_t ccm_m_set_nonce(ti_psa_aead_operation_t *op, const uint8_t *nonce, size_t nonce_length)
{
    size_t L;
    if (nonce_length < 7 || nonce_length > 13) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    L = 15U - nonce_length;
    op->nonce_len = (uint8_t) nonce_length;
    memcpy(op->u.ccm.nonce, nonce, nonce_length);
    memset(op->ctr, 0, 16);
    op->ctr[0] = (uint8_t) (L - 1U);
    memcpy(op->ctr + 1, nonce, nonce_length);
    op->ctr[15] = 1;                       /* A_1: the first data block */
    op->flags |= TI_PSA_AF_NONCE;
    return (op->flags & TI_PSA_AF_LENGTHS) ? ccm_m_start(op) : PSA_SUCCESS;
}

static psa_status_t ccm_m_set_lengths(ti_psa_aead_operation_t *op, size_t ad_length, size_t plaintext_length)
{
    if (ad_length >= 0xFF00U) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    op->ad_len = ad_length;
    op->msg_len = plaintext_length;
    op->flags |= TI_PSA_AF_LENGTHS;
    return (op->flags & TI_PSA_AF_NONCE) ? ccm_m_start(op) : PSA_SUCCESS;
}

static psa_status_t ccm_m_update_ad(ti_psa_aead_operation_t *op, const uint8_t *input, size_t input_length)
{
    if (!(op->flags & TI_PSA_AF_START)) {
        return PSA_ERROR_BAD_STATE;
    }
    if (input_length == 0) {
        return PSA_SUCCESS;
    }
    if (op->ad_done + input_length > op->ad_len) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ccm_m_feed(op, input, input_length, input_length >= TI_PSA_MULTI_HW_MIN) != 0) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    op->ad_done += input_length;
    if (op->ad_done == op->ad_len && ccm_m_flush(op) != 0) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    return PSA_SUCCESS;
}

static psa_status_t ccm_m_update(ti_psa_aead_operation_t *op, const uint8_t *input, size_t input_length, uint8_t *output,
                                 size_t output_size, size_t *output_length)
{
    int route = input_length >= TI_PSA_MULTI_HW_MIN;
    if (!(op->flags & TI_PSA_AF_START)) {
        return PSA_ERROR_BAD_STATE;
    }
    if (output_size < input_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (input_length == 0) {
        return PSA_SUCCESS;
    }
    if (op->ad_done != op->ad_len || op->msg_done + input_length > op->msg_len || OV_BAD(input, output, input_length)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (op->encrypt) {                                        /* MAC over the plaintext, then CTR */
        if (ccm_m_feed(op, input, input_length, route) != 0) { return PSA_ERROR_HARDWARE_FAILURE; }
        if (aead_m_ctr(op, input, output, input_length, 0, route) != 0) {
            mbedtls_platform_zeroize(output, input_length);
            return PSA_ERROR_HARDWARE_FAILURE;
        }
    } else {                                                  /* CTR first, MAC over the plaintext */
        if (aead_m_ctr(op, input, output, input_length, 0, route) != 0) {
            mbedtls_platform_zeroize(output, input_length);
            return PSA_ERROR_HARDWARE_FAILURE;
        }
        if (ccm_m_feed(op, output, input_length, route) != 0) { return PSA_ERROR_HARDWARE_FAILURE; }
    }
    op->msg_done += input_length;
    *output_length = input_length;
    return PSA_SUCCESS;
}

/* tag (tag_len bytes) of the finished message */
static psa_status_t ccm_m_tag(ti_psa_aead_operation_t *op, uint8_t tag[16])
{
    uint8_t a0[16], s0[16];
    size_t L = 15U - op->nonce_len;
    if (!(op->flags & TI_PSA_AF_START) || op->ad_done != op->ad_len || op->msg_done != op->msg_len) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ccm_m_flush(op) != 0) { return PSA_ERROR_HARDWARE_FAILURE; }
    memset(a0, 0, 16);
    a0[0] = (uint8_t) (L - 1U);
    memcpy(a0 + 1, op->u.ccm.nonce, op->nonce_len);        /* A_0: counter 0 */
    if (sw_blk(op, a0, s0) != 0) { return PSA_ERROR_HARDWARE_FAILURE; }
    for (int i = 0; i < 16; i++) { tag[i] = (uint8_t) (op->mac[i] ^ s0[i]); }
    mbedtls_platform_zeroize(s0, sizeof(s0));
    return PSA_SUCCESS;
}
#endif /* TI_PSA_DRV_CCM_MULTI */

#if TI_PSA_DRV_GCM_MULTI
/* ---- GCM ---- (the state of mbedtls_gcm_* / NIST SP 800-38D) */
#define GCM_MAX_LEN 0xFFFFFFFE0ULL   /* 2^36 - 32 bytes */

static ghash_t *gcm_g(ti_psa_aead_operation_t *op) { return (ghash_t *) (void *) op->u.gcm.hh; }

/* acc = acc * H */
static void gcm_m_mult(ti_psa_aead_operation_t *op)
{
    static const uint8_t zero[16] = { 0 };
    ghash_mult(gcm_g(op), op->mac, zero);
}

/* absorb data into the GHASH stream whose length so far is *count (partial blocks are XORed into the accumulator) */
static void gcm_m_absorb(ti_psa_aead_operation_t *op, uint64_t *count, const uint8_t *data, size_t len)
{
    size_t off = (size_t) (*count & 15U);
    *count += len;
    if (off != 0) {
        size_t use = 16U - off;
        if (use > len) { use = len; }
        for (size_t i = 0; i < use; i++) { op->mac[off + i] ^= data[i]; }
        data += use; len -= use;
        if (off + use == 16U) { gcm_m_mult(op); }
    }
    while (len >= 16U) {
        ghash_mult(gcm_g(op), op->mac, data);
        data += 16; len -= 16;
    }
    for (size_t i = 0; i < len; i++) { op->mac[i] ^= data[i]; }
}

static psa_status_t gcm_m_set_nonce(ti_psa_aead_operation_t *op, const uint8_t *nonce, size_t nonce_length)
{
    uint8_t h[16] = { 0 }, j0[16] = { 0 };
    ghash_t *g = gcm_g(op);
    psa_status_t st = PSA_SUCCESS;
    if (nonce_length == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (sw_blk(op, h, h) != 0) {
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    ghash_init(g, h);
    if (nonce_length == 12) {
        memcpy(j0, nonce, 12);
        j0[15] = 1;
    } else {
        uint8_t lenblk[16] = { 0 };
        uint64_t bits = (uint64_t) nonce_length * 8U;
        ghash_update(g, j0, nonce, nonce_length);
        be32(lenblk + 8, (uint32_t) (bits >> 32)); be32(lenblk + 12, (uint32_t) bits);
        ghash_mult(g, j0, lenblk);
    }
    if (sw_blk(op, j0, op->u.gcm.base) != 0) {
        st = PSA_ERROR_HARDWARE_FAILURE;
    } else {
        memcpy(op->ctr, j0, 16);
        ctr_inc(op->ctr, 1);                   /* the first data block uses inc32(J0) */
        memset(op->mac, 0, 16);
        op->flags |= TI_PSA_AF_NONCE;
    }
    mbedtls_platform_zeroize(h, sizeof(h));
    mbedtls_platform_zeroize(j0, sizeof(j0));
    return st;
}

static psa_status_t gcm_m_update_ad(ti_psa_aead_operation_t *op, const uint8_t *input, size_t input_length)
{
    if (!(op->flags & TI_PSA_AF_NONCE)) {
        return PSA_ERROR_BAD_STATE;
    }
    if (input_length == 0) {
        return PSA_SUCCESS;
    }
    if (op->msg_done != 0 || op->ad_done + input_length < op->ad_done || ((op->ad_done + input_length) >> 61) != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    gcm_m_absorb(op, &op->ad_done, input, input_length);
    return PSA_SUCCESS;
}

static psa_status_t gcm_m_update(ti_psa_aead_operation_t *op, const uint8_t *input, size_t input_length, uint8_t *output,
                                 size_t output_size, size_t *output_length)
{
    int route = input_length >= TI_PSA_MULTI_HW_MIN;
    if (!(op->flags & TI_PSA_AF_NONCE)) {
        return PSA_ERROR_BAD_STATE;
    }
    if (output_size < input_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (input_length == 0) {
        return PSA_SUCCESS;
    }
    if (OV_BAD(input, output, input_length) || (uint64_t) op->msg_done + input_length > GCM_MAX_LEN) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (op->msg_done == 0 && (op->ad_done & 15U) != 0) {
        gcm_m_mult(op);                        /* the last partial block of the AD is complete now */
    }
    if (op->encrypt) {                         /* CTR, then GHASH of the ciphertext */
        if (aead_m_ctr(op, input, output, input_length, 1, route) != 0) {
            mbedtls_platform_zeroize(output, input_length);
            return PSA_ERROR_HARDWARE_FAILURE;
        }
        gcm_m_absorb(op, &op->msg_done, output, input_length);
    } else {                                   /* GHASH of the ciphertext, then CTR (in place safe) */
        gcm_m_absorb(op, &op->msg_done, input, input_length);
        if (aead_m_ctr(op, input, output, input_length, 1, route) != 0) {
            mbedtls_platform_zeroize(output, input_length);
            return PSA_ERROR_HARDWARE_FAILURE;
        }
    }
    *output_length = input_length;
    return PSA_SUCCESS;
}

/* full 16 byte tag */
static psa_status_t gcm_m_tag(ti_psa_aead_operation_t *op, uint8_t tag[16])
{
    uint8_t lenblk[16] = { 0 };
    uint64_t abits = op->ad_done * 8U, mbits = op->msg_done * 8U;
    if (!(op->flags & TI_PSA_AF_NONCE)) {
        return PSA_ERROR_BAD_STATE;
    }
    if (op->msg_done == 0 && (op->ad_done & 15U) != 0) { gcm_m_mult(op); }
    if ((op->msg_done & 15U) != 0) { gcm_m_mult(op); }
    memcpy(tag, op->u.gcm.base, 16);
    if (op->ad_done != 0 || op->msg_done != 0) {
        be32(lenblk, (uint32_t) (abits >> 32)); be32(lenblk + 4, (uint32_t) abits);
        be32(lenblk + 8, (uint32_t) (mbits >> 32)); be32(lenblk + 12, (uint32_t) mbits);
        ghash_mult(gcm_g(op), op->mac, lenblk);
        for (int i = 0; i < 16; i++) { tag[i] ^= op->mac[i]; }
    }
    return PSA_SUCCESS;
}
#endif /* TI_PSA_DRV_GCM_MULTI */

#endif /* TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI */

psa_status_t ti_psa_aead_encrypt_setup(ti_psa_aead_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer,
                                       size_t key_buffer_size, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(AEAD_ENCRYPT_SETUP);
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    return aead_m_setup(operation, attributes, key_buffer, key_buffer_size, alg, 1);
#else
    (void) operation; (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_aead_decrypt_setup(ti_psa_aead_operation_t *operation, const psa_key_attributes_t *attributes, const uint8_t *key_buffer,
                                       size_t key_buffer_size, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(AEAD_DECRYPT_SETUP);
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    return aead_m_setup(operation, attributes, key_buffer, key_buffer_size, alg, 0);
#else
    (void) operation; (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_aead_set_nonce(ti_psa_aead_operation_t *operation, const uint8_t *nonce, size_t nonce_length)
{
    TI_PSA_STAT_CALL(AEAD_SET_NONCE);
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    if (!operation->hw) { return PSA_ERROR_BAD_STATE; }
#if TI_PSA_DRV_CCM_MULTI
    if (operation->mode == TI_PSA_AEAD_CCM) { TI_PSA_RET(AEAD_SET_NONCE, ccm_m_set_nonce(operation, nonce, nonce_length)); }
#endif
#if TI_PSA_DRV_GCM_MULTI
    if (operation->mode == TI_PSA_AEAD_GCM) { TI_PSA_RET(AEAD_SET_NONCE, gcm_m_set_nonce(operation, nonce, nonce_length)); }
#endif
#endif
    (void) operation; (void) nonce; (void) nonce_length;
    return PSA_ERROR_BAD_STATE;
}

psa_status_t ti_psa_aead_set_lengths(ti_psa_aead_operation_t *operation, size_t ad_length, size_t plaintext_length)
{
    TI_PSA_STAT_CALL(AEAD_SET_LENGTHS);
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    if (!operation->hw) { return PSA_ERROR_BAD_STATE; }
#if TI_PSA_DRV_CCM_MULTI
    if (operation->mode == TI_PSA_AEAD_CCM) { TI_PSA_RET(AEAD_SET_LENGTHS, ccm_m_set_lengths(operation, ad_length, plaintext_length)); }
#endif
#if TI_PSA_DRV_GCM_MULTI
    if (operation->mode == TI_PSA_AEAD_GCM) { operation->flags |= TI_PSA_AF_LENGTHS; (void) ad_length; (void) plaintext_length; return PSA_SUCCESS; }   /* GCM counts the lengths itself */
#endif
#endif
    (void) operation; (void) ad_length; (void) plaintext_length;
    return PSA_ERROR_BAD_STATE;
}

psa_status_t ti_psa_aead_update_ad(ti_psa_aead_operation_t *operation, const uint8_t *input, size_t input_length)
{
    TI_PSA_STAT_CALL(AEAD_UPDATE_AD);
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    if (!operation->hw) { return PSA_ERROR_BAD_STATE; }
#if TI_PSA_DRV_CCM_MULTI
    if (operation->mode == TI_PSA_AEAD_CCM) { TI_PSA_RET(AEAD_UPDATE_AD, ccm_m_update_ad(operation, input, input_length)); }
#endif
#if TI_PSA_DRV_GCM_MULTI
    if (operation->mode == TI_PSA_AEAD_GCM) { TI_PSA_RET(AEAD_UPDATE_AD, gcm_m_update_ad(operation, input, input_length)); }
#endif
#endif
    (void) operation; (void) input; (void) input_length;
    return PSA_ERROR_BAD_STATE;
}

psa_status_t ti_psa_aead_update(ti_psa_aead_operation_t *operation, const uint8_t *input, size_t input_length, uint8_t *output,
                                size_t output_size, size_t *output_length)
{
    TI_PSA_STAT_CALL(AEAD_UPDATE);
    *output_length = 0;
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    if (!operation->hw) { return PSA_ERROR_BAD_STATE; }
#if TI_PSA_DRV_CCM_MULTI
    if (operation->mode == TI_PSA_AEAD_CCM) {
        TI_PSA_RET(AEAD_UPDATE, ccm_m_update(operation, input, input_length, output, output_size, output_length));
    }
#endif
#if TI_PSA_DRV_GCM_MULTI
    if (operation->mode == TI_PSA_AEAD_GCM) {
        TI_PSA_RET(AEAD_UPDATE, gcm_m_update(operation, input, input_length, output, output_size, output_length));
    }
#endif
#endif
    (void) operation; (void) input; (void) input_length; (void) output; (void) output_size;
    return PSA_ERROR_BAD_STATE;
}

psa_status_t ti_psa_aead_finish(ti_psa_aead_operation_t *operation, uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
                                uint8_t *tag, size_t tag_size, size_t *tag_length)
{
    TI_PSA_STAT_CALL(AEAD_FINISH);
    (void) ciphertext; (void) ciphertext_size;
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    if (operation->hw && operation->encrypt) {
        uint8_t full[16];
        psa_status_t st = PSA_ERROR_BAD_STATE;
        if (tag_size < operation->tag_len) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
#if TI_PSA_DRV_CCM_MULTI
        if (operation->mode == TI_PSA_AEAD_CCM) { st = ccm_m_tag(operation, full); }
#endif
#if TI_PSA_DRV_GCM_MULTI
        if (operation->mode == TI_PSA_AEAD_GCM) { st = gcm_m_tag(operation, full); }
#endif
        if (st == PSA_SUCCESS) {
            memcpy(tag, full, operation->tag_len);
            *tag_length = operation->tag_len;
            *ciphertext_length = 0;
        }
        mbedtls_platform_zeroize(full, sizeof(full));
        TI_PSA_RET(AEAD_FINISH, st);
    }
#endif
    (void) operation; (void) ciphertext_length; (void) tag; (void) tag_size; (void) tag_length;
    return PSA_ERROR_BAD_STATE;
}

psa_status_t ti_psa_aead_verify(ti_psa_aead_operation_t *operation, uint8_t *plaintext, size_t plaintext_size, size_t *plaintext_length,
                                const uint8_t *tag, size_t tag_length)
{
    TI_PSA_STAT_CALL(AEAD_VERIFY);
    (void) plaintext; (void) plaintext_size;
#if TI_PSA_DRV_GCM_MULTI || TI_PSA_DRV_CCM_MULTI
    if (operation->hw && !operation->encrypt) {
        uint8_t full[16];
        psa_status_t st = PSA_ERROR_BAD_STATE;
#if TI_PSA_DRV_CCM_MULTI
        if (operation->mode == TI_PSA_AEAD_CCM) { st = ccm_m_tag(operation, full); }
#endif
#if TI_PSA_DRV_GCM_MULTI
        if (operation->mode == TI_PSA_AEAD_GCM) { st = gcm_m_tag(operation, full); }
#endif
        if (st == PSA_SUCCESS) {
            *plaintext_length = 0;
            if (tag_length != operation->tag_len || ct_diff(full, tag, tag_length) != 0) {
                st = PSA_ERROR_INVALID_SIGNATURE;
            }
        }
        mbedtls_platform_zeroize(full, sizeof(full));
        TI_PSA_RET(AEAD_VERIFY, st);
    }
#endif
    (void) operation; (void) plaintext_length; (void) tag; (void) tag_length;
    return PSA_ERROR_BAD_STATE;
}

psa_status_t ti_psa_aead_abort(ti_psa_aead_operation_t *operation)
{
    TI_PSA_STAT_CALL(AEAD_ABORT);
    mbedtls_platform_zeroize(operation, sizeof(*operation));
    TI_PSA_STAT_HW(AEAD_ABORT);
    return PSA_SUCCESS;
}
