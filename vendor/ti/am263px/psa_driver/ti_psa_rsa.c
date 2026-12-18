/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 * Portions derived from Mbed TLS library/rsa.c (constant time v1.5 unpadding, OAEP unpadding, PSS), Copyright The Mbed TLS Contributors,
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 *
 * TI PSA driver, RSA on the PKA: PKCS#1 v1.5 sign / verify / encrypt / decrypt, PSS sign / verify, OAEP encrypt / decrypt.  The padding is
 * done here (the 4.x builtin RSA has no hook for the modular exponentiation); the exponentiations run on the PKA (ti_psa_pka_rsa.c).
 *
 * Keys: the PSA formats (RSAPrivateKey / RSAPublicKey DER) are parsed with the builtin strict parser (mbedtls_psa_rsa_load_representation:
 * rejects trailing data, negative / zero / oversized integers, inconsistent CRT values) - the driver has no DER code of its own.
 *
 * Rules: anything the PKA or this file cannot do (key sizes outside the PKA limits, input lengths other than the modulus length, output
 * buffers too small, hash algorithms without a DigestInfo here, parse errors) answers PSA_ERROR_NOT_SUPPORTED BEFORE any output is written,
 * so the builtin software gives the specified result or error.  Once the PKA has been used a failure is PSA_ERROR_HARDWARE_FAILURE.
 * See results/v4/hw_e/rsa_driver_security.md for what is constant time.
 */
#include "psa_driver/ti_psa_pka.h"
#include <string.h>
#include "mbedtls/platform.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/private/rsa.h"
#include "psa_crypto_rsa.h"
#include "mbedtls/constant_time.h"
#include "constant_time_internal.h"
#include "psa_driver/ti_psa_int.h"

#define RSA_BUF 512U     /* RSA-4096 */

#if defined(TI_PSA_DRV_TRACE)
#include <kernel/dpl/DebugP.h>
#define TR(...) DebugP_log(__VA_ARGS__)
#else
#define TR(...) ((void) 0)
#endif

#if TI_PSA_DRV_RSA

/* ---- helpers ------------------------------------------------------------------------------------------------------------ */

static int ti_rng(void *p, unsigned char *b, size_t n)
{
    (void) p;
    return psa_generate_random(b, n) == PSA_SUCCESS ? 0 : -1;
}

/* digest length of the hash algorithms this file serves; 0 = not served */
static size_t hash_len(psa_algorithm_t h)
{
    switch (h) {
        case PSA_ALG_SHA_1:   return 20;
        case PSA_ALG_SHA_224: return 28;
        case PSA_ALG_SHA_256: return 32;
        case PSA_ALG_SHA_384: return 48;
        case PSA_ALG_SHA_512: return 64;
        default: return 0;
    }
}

/* DER DigestInfo prefix (RFC 8017 9.2 note 1) */
static const uint8_t *digest_info(psa_algorithm_t h, size_t *len)
{
    static const uint8_t p1[]   = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14 };
    static const uint8_t p224[] = { 0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c };
    static const uint8_t p256[] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
    static const uint8_t p384[] = { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 };
    static const uint8_t p512[] = { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 };
    switch (h) {
        case PSA_ALG_SHA_1:   *len = sizeof(p1);   return p1;
        case PSA_ALG_SHA_224: *len = sizeof(p224); return p224;
        case PSA_ALG_SHA_256: *len = sizeof(p256); return p256;
        case PSA_ALG_SHA_384: *len = sizeof(p384); return p384;
        case PSA_ALG_SHA_512: *len = sizeof(p512); return p512;
        default: *len = 0; return NULL;
    }
}

/* out = Hash(a | b | c); 0 or -1.  Goes through the PSA hash (so through the SHA engine of this driver when it is enabled). */
static int hash3(psa_algorithm_t h, const uint8_t *a, size_t al, const uint8_t *b, size_t bl, const uint8_t *c, size_t cl, uint8_t *out)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t n;
    if (psa_hash_setup(&op, h) != PSA_SUCCESS) { return -1; }
    if ((al != 0 && psa_hash_update(&op, a, al) != PSA_SUCCESS) || (bl != 0 && psa_hash_update(&op, b, bl) != PSA_SUCCESS) ||
        (cl != 0 && psa_hash_update(&op, c, cl) != PSA_SUCCESS) || psa_hash_finish(&op, out, PSA_HASH_MAX_SIZE, &n) != PSA_SUCCESS) {
        psa_hash_abort(&op);
        return -1;
    }
    return 0;
}

/* MGF1: dst ^= MGF(src, dlen) */
static int mgf_mask(uint8_t *dst, size_t dlen, const uint8_t *src, size_t slen, psa_algorithm_t h)
{
    uint8_t counter[4] = { 0 }, mask[PSA_HASH_MAX_SIZE];
    size_t hl = hash_len(h), use;
    int rc = 0;
    while (dlen > 0 && rc == 0) {
        use = dlen < hl ? dlen : hl;
        rc = hash3(h, src, slen, counter, 4, NULL, 0, mask);
        for (size_t i = 0; rc == 0 && i < use; i++) { *dst++ ^= mask[i]; }
        counter[3]++;
        dlen -= use;
    }
    mbedtls_platform_zeroize(mask, sizeof(mask));
    return rc;
}

/* load a key; NULL when it is not usable by this driver (-> NOT_SUPPORTED) */
/* cost of the DER parse / key validation per call (no key cache): cycles and count, TI_PSA_DRV_STATS builds only */
#if defined(TI_PSA_DRV_STATS)
#include <kernel/dpl/CycleCounterP.h>
static uint32_t s_load_cycles, s_loads;
void ti_psa_drv_rsa_load_stats(uint32_t *cycles, uint32_t *n) { *cycles = s_load_cycles; *n = s_loads; }
#define LOAD_T0 uint32_t t0_ = CycleCounterP_getCount32()
#define LOAD_T1 do { s_load_cycles += CycleCounterP_getCount32() - t0_; s_loads++; } while (0)
#else
void ti_psa_drv_rsa_load_stats(uint32_t *cycles, uint32_t *n) { *cycles = 0; *n = 0; }
#define LOAD_T0 (void) 0
#define LOAD_T1 (void) 0
#endif

static mbedtls_rsa_context *rsa_load(psa_key_type_t type, const uint8_t *key, size_t key_len)
{
    mbedtls_rsa_context *rsa = NULL;
    psa_status_t lst;
    LOAD_T0;
    lst = mbedtls_psa_rsa_load_representation(type, key, key_len, &rsa);
    LOAD_T1;
    if (lst != PSA_SUCCESS) {
        if (rsa != NULL) { mbedtls_rsa_free(rsa); mbedtls_free(rsa); }
        return NULL;
    }
    return rsa;
}

static void rsa_release(mbedtls_rsa_context *rsa)
{
    if (rsa != NULL) {
        mbedtls_rsa_free(rsa);
        mbedtls_free(rsa);
    }
}

/* the key sizes / shapes of the PKA (3.6.8 limits) */
static int pub_ok(const mbedtls_rsa_context *rsa)
{
    size_t k = mbedtls_rsa_get_len(rsa);
    /* The word counts of N (and of P, Q below) must be even: the sizes tested on the PKA with the 3.6.8 port are the multiples of 64 bits, and an
     * odd word count (e.g. a 1032 bit generated key) makes the engine hang (psa_keygen, TRNG-random keys: intermittent hang of the suite). */
    return k >= 16 && k <= RSA_BUF && mbedtls_mpi_get_bit(&rsa->N, 0) == 1 && mbedtls_mpi_bitlen(&rsa->E) <= 64 &&
           mbedtls_mpi_cmp_int(&rsa->E, 0) > 0 && (ti_pka_mpi_words(&rsa->N) & 1U) == 0;
}

static int priv_ok(const mbedtls_rsa_context *rsa)
{
    return pub_ok(rsa) && rsa->P.p != NULL && rsa->Q.p != NULL && rsa->DP.p != NULL && rsa->DQ.p != NULL && rsa->QP.p != NULL &&
           ti_pka_mpi_words(&rsa->P) >= 2 && ti_pka_mpi_words(&rsa->P) <= 64 && ti_pka_mpi_words(&rsa->Q) >= 2 &&
           ti_pka_mpi_words(&rsa->Q) <= 64 && (ti_pka_mpi_words(&rsa->P) & 1U) == 0 && (ti_pka_mpi_words(&rsa->Q) & 1U) == 0;
}

/* out = in^e mod N, both k bytes.  0, TI_PKA_NOT_APPLICABLE (input >= N or 0), or an error */
static int pub_raw(const mbedtls_rsa_context *rsa, const uint8_t *in, uint8_t *out)
{
    size_t k = mbedtls_rsa_get_len(rsa);
    mbedtls_mpi X, R;
    int rc;
    mbedtls_mpi_init(&X); mbedtls_mpi_init(&R);
    TR("TR pub k=%u\r\n", (unsigned) k);
    rc = mbedtls_mpi_read_binary(&X, in, k);
    if (rc == 0) { rc = ti_pka_rsa_public(&R, &X, &rsa->E, &rsa->N); }
    TR("TR pub rc=%d\r\n", rc);
    if (rc == 0) { rc = mbedtls_mpi_write_binary(&R, out, k); }
    mbedtls_mpi_free(&X); mbedtls_mpi_free(&R);
    return rc;
}

/* out = in^d mod N on the PKA CRT with base blinding and a public-op check of the result (fault / glitch defence).
 * 0, TI_PKA_NOT_APPLICABLE (nothing computed), TI_PKA_HW_ERR (engine failure or the check failed), or a bignum error */
static int priv_raw(const mbedtls_rsa_context *rsa, const uint8_t *in, uint8_t *out)
{
    size_t k = mbedtls_rsa_get_len(rsa);
    mbedtls_mpi X, R, RI, RE, XB, Y, C, DP2, DQ2;
    int rc, tries = 0;
    mbedtls_mpi_init(&X); mbedtls_mpi_init(&R); mbedtls_mpi_init(&RI); mbedtls_mpi_init(&RE);
    mbedtls_mpi_init(&XB); mbedtls_mpi_init(&Y); mbedtls_mpi_init(&C); mbedtls_mpi_init(&DP2); mbedtls_mpi_init(&DQ2);

    rc = mbedtls_mpi_read_binary(&X, in, k);
    if (rc != 0) { goto exit; }
    if (mbedtls_mpi_cmp_int(&X, 0) <= 0 || mbedtls_mpi_cmp_mpi(&X, &rsa->N) >= 0) { rc = TI_PKA_NOT_APPLICABLE; goto exit; }
    /* The inverse of the blinding value is also computed on the PKA, with the same CRT engine: for exponents p-2 and q-2 it returns
     * r^(p-2) mod p and r^(q-2) mod q recombined = r^-1 mod n (Fermat), so no software gcd / inversion (the 4.x constant time bignum
     * inversion costs 100s of ms at 2048 bits).  The product r * r^-1 mod n = 1 is checked; a random r with a common factor with n (or
     * any engine error) just draws another r. */
    if ((rc = mbedtls_mpi_sub_int(&DP2, &rsa->P, 2)) != 0 || (rc = mbedtls_mpi_sub_int(&DQ2, &rsa->Q, 2)) != 0) { goto exit; }
    for (;;) {
        if (++tries > 10) { rc = TI_PKA_HW_ERR; goto exit; }
        if ((rc = mbedtls_mpi_random(&R, 2, &rsa->N, ti_rng, NULL)) != 0) { goto exit; }
        TR("TR priv r^-1\r\n");
        if ((rc = ti_pka_rsa_crt(&RI, &R, &rsa->P, &rsa->Q, &DP2, &DQ2, &rsa->QP)) != 0) { goto exit; }
        if ((rc = mbedtls_mpi_mul_mpi(&C, &R, &RI)) != 0 || (rc = mbedtls_mpi_mod_mpi(&C, &C, &rsa->N)) != 0) { goto exit; }
        if (mbedtls_mpi_cmp_int(&C, 1) == 0) { break; }
    }
    /* XB = X * R^e mod N, R^e on the PKA */
    if ((rc = ti_pka_rsa_public(&RE, &R, &rsa->E, &rsa->N)) != 0) { goto exit; }
    if ((rc = mbedtls_mpi_mul_mpi(&XB, &X, &RE)) != 0 || (rc = mbedtls_mpi_mod_mpi(&XB, &XB, &rsa->N)) != 0) { goto exit; }
    if (mbedtls_mpi_cmp_int(&XB, 0) <= 0) { rc = TI_PKA_HW_ERR; goto exit; }
    /* Y = XB^d mod N, then Y * R^-1 */
    TR("TR priv crt\r\n");
    if ((rc = ti_pka_rsa_crt(&Y, &XB, &rsa->P, &rsa->Q, &rsa->DP, &rsa->DQ, &rsa->QP)) != 0) { goto exit; }
    if ((rc = mbedtls_mpi_mul_mpi(&Y, &Y, &RI)) != 0 || (rc = mbedtls_mpi_mod_mpi(&Y, &Y, &rsa->N)) != 0) { goto exit; }
    /* check: Y^e == X */
    TR("TR priv check\r\n");
    if ((rc = ti_pka_rsa_public(&C, &Y, &rsa->E, &rsa->N)) != 0) { if (rc == TI_PKA_NOT_APPLICABLE) { rc = TI_PKA_HW_ERR; } goto exit; }
    if (mbedtls_mpi_cmp_mpi(&C, &X) != 0) { rc = TI_PKA_HW_ERR; goto exit; }
    rc = mbedtls_mpi_write_binary(&Y, out, k);
exit:
    mbedtls_mpi_free(&X); mbedtls_mpi_free(&R); mbedtls_mpi_free(&RI); mbedtls_mpi_free(&RE);
    mbedtls_mpi_free(&XB); mbedtls_mpi_free(&Y); mbedtls_mpi_free(&C); mbedtls_mpi_free(&DP2); mbedtls_mpi_free(&DQ2);
    return rc;
}

static psa_status_t rc_to_status(int rc)
{
    if (rc == 0) { return PSA_SUCCESS; }
    if (rc == TI_PKA_NOT_APPLICABLE) { return PSA_ERROR_NOT_SUPPORTED; }
    return PSA_ERROR_HARDWARE_FAILURE;
}

/* ---- PKCS#1 v1.5 signature encoding ------------------------------------------------------------------------------------- */

/* EMSA-PKCS1-v1_5 into em[k]; hash_alg = 0: raw data.  0, or -1 when it does not fit / unknown hash */
static int emsa_v15(uint8_t *em, size_t k, psa_algorithm_t hash_alg, const uint8_t *hash, size_t hl)
{
    const uint8_t *pre = NULL;
    size_t pl = 0, tl;
    if (hash_alg != 0) {
        pre = digest_info(hash_alg, &pl);
        if (pre == NULL || hl != hash_len(hash_alg)) { return -1; }
    }
    tl = pl + hl;
    if (k < tl + 11) { return -1; }
    em[0] = 0x00; em[1] = 0x01;
    memset(em + 2, 0xFF, k - tl - 3);
    em[k - tl - 1] = 0x00;
    if (pl != 0) { memcpy(em + k - tl, pre, pl); }
    memcpy(em + k - hl, hash, hl);
    return 0;
}

#endif /* TI_PSA_DRV_RSA */

/* ---- sign / verify (called by ti_psa_signature.c) ----------------------------------------------------------------------- */

psa_status_t ti_rsa_sign_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                              const uint8_t *hash, size_t hash_length, uint8_t *signature, size_t signature_size, size_t *signature_length)
{
#if TI_PSA_DRV_RSA
    mbedtls_rsa_context *rsa;
    uint8_t em[RSA_BUF];
    psa_algorithm_t ha = PSA_ALG_SIGN_GET_HASH(alg);
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t k;
    int rc;

    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_RSA_KEY_PAIR || !(PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) || PSA_ALG_IS_RSA_PSS(alg))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if ((ha != 0 && hash_len(ha) != hash_length) || (ha == 0 && !PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    rsa = rsa_load(PSA_KEY_TYPE_RSA_KEY_PAIR, key, key_len);
    if (rsa == NULL) { return PSA_ERROR_NOT_SUPPORTED; }
    k = mbedtls_rsa_get_len(rsa);
    if (!priv_ok(rsa) || signature_size < k) { goto exit; }

    if (PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg)) {
        if (emsa_v15(em, k, ha, hash, hash_length) != 0) { goto exit; }
    } else {
        /* EMSA-PSS, salt as large as the hash (or what fits), the rule of the builtin signer (MBEDTLS_RSA_SALT_LEN_ANY) */
        size_t hl = hash_length, slen, msb, offset = 0;
        uint8_t *p = em;
        if (k < hl + (hl - 2) + 2) { goto exit; }
        slen = (k >= hl + hl + 2) ? hl : k - hl - 2;
        memset(em, 0, k);
        msb = mbedtls_mpi_bitlen(&rsa->N) - 1;
        p += k - hl - slen - 2;
        *p++ = 0x01;
        if (psa_generate_random(p, slen) != PSA_SUCCESS) { st = PSA_ERROR_INSUFFICIENT_ENTROPY; goto exit; }
        {
            static const uint8_t zeros[8] = { 0 };
            uint8_t *salt = p;
            p += slen;
            if (hash3(ha, zeros, 8, hash, hl, salt, slen, p) != 0) { st = PSA_ERROR_HARDWARE_FAILURE; goto exit; }
        }
        if (msb % 8 == 0) { offset = 1; }
        if (mgf_mask(em + offset, k - hl - 1 - offset, p, hl, ha) != 0) { st = PSA_ERROR_HARDWARE_FAILURE; goto exit; }
        em[0] &= (uint8_t) (0xFF >> (k * 8 - msb));
        p += hl;
        *p = 0xBC;
    }
    rc = priv_raw(rsa, em, signature);
    st = rc_to_status(rc);
    if (st == PSA_SUCCESS) {
        *signature_length = k;
    } else if (st != PSA_ERROR_NOT_SUPPORTED) {
        mbedtls_platform_zeroize(signature, k);
    }
exit:
    mbedtls_platform_zeroize(em, sizeof(em));
    rsa_release(rsa);
    return st;
#else
    (void) attributes; (void) key; (void) key_len; (void) alg; (void) hash; (void) hash_length; (void) signature;
    (void) signature_size; (void) signature_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_rsa_verify_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                                const uint8_t *hash, size_t hash_length, const uint8_t *signature, size_t signature_length)
{
#if TI_PSA_DRV_RSA
    mbedtls_rsa_context *rsa;
    uint8_t em[RSA_BUF], exp[RSA_BUF];
    psa_algorithm_t ha = PSA_ALG_SIGN_GET_HASH(alg);
    psa_key_type_t type = psa_get_key_type(attributes);
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t k;
    int rc;

    if ((type != PSA_KEY_TYPE_RSA_KEY_PAIR && type != PSA_KEY_TYPE_RSA_PUBLIC_KEY) ||
        !(PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg) || PSA_ALG_IS_RSA_PSS(alg))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if ((ha != 0 && hash_len(ha) != hash_length) || (ha == 0 && !PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    rsa = rsa_load(type, key, key_len);
    if (rsa == NULL) { return PSA_ERROR_NOT_SUPPORTED; }
    k = mbedtls_rsa_get_len(rsa);
    if (!pub_ok(rsa) || signature_length != k) { goto exit; }

    rc = pub_raw(rsa, signature, em);
    if (rc != 0) { st = rc_to_status(rc); goto exit; }
    st = PSA_ERROR_INVALID_SIGNATURE;
    if (PSA_ALG_IS_RSA_PKCS1V15_SIGN(alg)) {
        if (emsa_v15(exp, k, ha, hash, hash_length) != 0) { st = PSA_ERROR_NOT_SUPPORTED; goto exit; }
        if (memcmp(em, exp, k) == 0) { st = PSA_SUCCESS; }
    } else {
        size_t hl = hash_length, siglen = k, msb, observed;
        uint8_t *p = em, *hash_start;
        uint8_t result[PSA_HASH_MAX_SIZE];
        int expected;
        static const uint8_t zeros[8] = { 0 };
        if (PSA_ALG_IS_RSA_PSS_ANY_SALT(alg)) {
            expected = -1;
        } else {
            int room = (int) k - 2 - (int) hl;
            expected = room < 0 ? 0 : (room > (int) hl ? (int) hl : room);
        }
        if (em[k - 1] != 0xBC) { goto exit; }
        msb = mbedtls_mpi_bitlen(&rsa->N) - 1;
        if (em[0] >> (8 - k * 8 + msb)) { goto exit; }
        if (msb % 8 == 0) { p++; siglen -= 1; }
        if (siglen < hl + 2) { goto exit; }
        hash_start = p + siglen - hl - 1;
        if (mgf_mask(p, siglen - hl - 1, hash_start, hl, ha) != 0) { st = PSA_ERROR_HARDWARE_FAILURE; goto exit; }
        em[0] &= (uint8_t) (0xFF >> (siglen * 8 - msb));
        while (p < hash_start - 1 && *p == 0) { p++; }
        if (*p++ != 0x01) { goto exit; }
        observed = (size_t) (hash_start - p);
        if (expected >= 0 && observed != (size_t) expected) { goto exit; }
        if (hash3(ha, zeros, 8, hash, hl, p, observed, result) != 0) { st = PSA_ERROR_HARDWARE_FAILURE; goto exit; }
        if (memcmp(hash_start, result, hl) == 0) { st = PSA_SUCCESS; }
    }
exit:
    rsa_release(rsa);
    return st;
#else
    (void) attributes; (void) key; (void) key_len; (void) alg; (void) hash; (void) hash_length; (void) signature; (void) signature_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

/* ---- encrypt / decrypt -------------------------------------------------------------------------------------------------- */

#if TI_PSA_DRV_RSA
/* constant time EME-PKCS1-v1_5 unpadding: the function of Mbed TLS rsa.c (mbedtls_ct_rsaes_pkcs1_v15_unpadding), unchanged in logic.
 * Returns PSA_SUCCESS, PSA_ERROR_INVALID_PADDING or PSA_ERROR_BUFFER_TOO_SMALL without branching on secret data. */
static int ct_v15_unpadding(unsigned char *input, size_t ilen, unsigned char *output, size_t output_max_len, size_t *olen)
{
    int ret;
    size_t i, plaintext_max_size, pad_count = 0, plaintext_size = 0;
    mbedtls_ct_condition_t bad, pad_done, output_too_large;

    plaintext_max_size = (output_max_len > ilen - 11) ? ilen - 11 : output_max_len;
    bad = mbedtls_ct_bool(input[0]);
    bad = mbedtls_ct_bool_or(bad, mbedtls_ct_uint_ne(input[1], 2));
    pad_done = MBEDTLS_CT_FALSE;
    for (i = 2; i < ilen; i++) {
        mbedtls_ct_condition_t found = mbedtls_ct_uint_eq(input[i], 0);
        pad_done   = mbedtls_ct_bool_or(pad_done, found);
        pad_count += mbedtls_ct_uint_if_else_0(mbedtls_ct_bool_not(pad_done), 1);
    }
    bad = mbedtls_ct_bool_or(bad, mbedtls_ct_bool_not(pad_done));
    bad = mbedtls_ct_bool_or(bad, mbedtls_ct_uint_gt(8, pad_count));
    plaintext_size = mbedtls_ct_uint_if(bad, (unsigned) plaintext_max_size, (unsigned) (ilen - pad_count - 3));
    output_too_large = mbedtls_ct_uint_gt(plaintext_size, plaintext_max_size);
    ret = mbedtls_ct_error_if(bad, PSA_ERROR_INVALID_PADDING, mbedtls_ct_error_if_else_0(output_too_large, PSA_ERROR_BUFFER_TOO_SMALL));
    mbedtls_ct_zeroize_if(mbedtls_ct_bool_or(bad, output_too_large), input + 11, ilen - 11);
    plaintext_size = mbedtls_ct_uint_if(output_too_large, (unsigned) plaintext_max_size, (unsigned) plaintext_size);
    mbedtls_ct_memmove_left(input + ilen - plaintext_max_size, plaintext_max_size, plaintext_max_size - plaintext_size);
    if (output_max_len != 0) {
        memcpy(output, input + ilen - plaintext_max_size, plaintext_max_size);
    }
    *olen = plaintext_size;
    return ret;
}

/* constant time OAEP unpadding (logic of mbedtls_rsa_rsaes_oaep_decrypt) of the decrypted block buf[ilen] */
static int ct_oaep_unpadding(uint8_t *buf, size_t ilen, psa_algorithm_t ha, const uint8_t *label, size_t label_len,
                             uint8_t *output, size_t output_max_len, size_t *olen)
{
    size_t hl = hash_len(ha), i, pad_len = 0;
    uint8_t lhash[PSA_HASH_MAX_SIZE];
    uint8_t *p;
    mbedtls_ct_condition_t bad, in_padding;
    int ret;

    if (mgf_mask(buf + 1, hl, buf + hl + 1, ilen - hl - 1, ha) != 0 || mgf_mask(buf + hl + 1, ilen - hl - 1, buf + 1, hl, ha) != 0 ||
        hash3(ha, label, label_len, NULL, 0, NULL, 0, lhash) != 0) {
        mbedtls_platform_zeroize(lhash, sizeof(lhash));
        return PSA_ERROR_HARDWARE_FAILURE;
    }
    p = buf;
    bad = mbedtls_ct_bool(*p++);                    /* first byte must be 0 */
    p += hl;                                         /* skip the seed */
    bad = mbedtls_ct_bool_or(bad, mbedtls_ct_bool(mbedtls_ct_memcmp(lhash, p, hl)));
    p += hl;
    in_padding = MBEDTLS_CT_TRUE;
    for (i = 0; i < ilen - 2 * hl - 2; i++) {
        in_padding = mbedtls_ct_bool_and(in_padding, mbedtls_ct_uint_eq(p[i], 0));
        pad_len += mbedtls_ct_uint_if_else_0(in_padding, 1);
    }
    p += pad_len;
    bad = mbedtls_ct_bool_or(bad, mbedtls_ct_uint_ne(*p++, 0x01));
    /* single error path for every padding failure */
    if (bad != MBEDTLS_CT_FALSE) {
        ret = PSA_ERROR_INVALID_PADDING;
    } else if (ilen - (size_t) (p - buf) > output_max_len) {
        ret = PSA_ERROR_BUFFER_TOO_SMALL;
    } else {
        *olen = ilen - (size_t) (p - buf);
        if (*olen != 0) { memcpy(output, p, *olen); }
        ret = PSA_SUCCESS;
    }
    mbedtls_platform_zeroize(lhash, sizeof(lhash));
    return ret;
}
#endif /* TI_PSA_DRV_RSA */

psa_status_t ti_psa_asymmetric_encrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                       psa_algorithm_t alg, const uint8_t *input, size_t input_length, const uint8_t *salt,
                                       size_t salt_length, uint8_t *output, size_t output_size, size_t *output_length)
{
    TI_PSA_STAT_CALL(ASYMMETRIC_ENCRYPT);
#if TI_PSA_DRV_RSA
    mbedtls_rsa_context *rsa;
    uint8_t em[RSA_BUF];
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    psa_key_type_t type = psa_get_key_type(attributes);
    size_t k;
    int rc;

    if ((type != PSA_KEY_TYPE_RSA_KEY_PAIR && type != PSA_KEY_TYPE_RSA_PUBLIC_KEY) ||
        !(alg == PSA_ALG_RSA_PKCS1V15_CRYPT || PSA_ALG_IS_RSA_OAEP(alg))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    rsa = rsa_load(type, key_buffer, key_buffer_size);
    if (rsa == NULL) { return PSA_ERROR_NOT_SUPPORTED; }
    k = mbedtls_rsa_get_len(rsa);
    if (!pub_ok(rsa) || output_size < k) { goto exit; }
    if (alg == PSA_ALG_RSA_PKCS1V15_CRYPT) {
        size_t nb_pad;
        uint8_t *p = em;
        if (input_length + 11 < input_length || k < input_length + 11) { goto exit; }
        nb_pad = k - 3 - input_length;
        *p++ = 0; *p++ = 2;
        while (nb_pad-- > 0) {
            int tries = 100;
            do {
                if (psa_generate_random(p, 1) != PSA_SUCCESS) { st = PSA_ERROR_INSUFFICIENT_ENTROPY; goto exit; }
            } while (*p == 0 && --tries);
            if (tries == 0) { st = PSA_ERROR_INSUFFICIENT_ENTROPY; goto exit; }
            p++;
        }
        *p++ = 0;
        if (input_length != 0) { memcpy(p, input, input_length); }
    } else {
        psa_algorithm_t ha = PSA_ALG_RSA_OAEP_GET_HASH(alg);
        size_t hl = hash_len(ha);
        uint8_t *p = em;
        if (hl == 0 || k < 2 * hl + 2 || input_length > k - 2 * hl - 2) { goto exit; }
        memset(em, 0, k);
        p++;                                                    /* em[0] = 0 */
        if (psa_generate_random(p, hl) != PSA_SUCCESS) { st = PSA_ERROR_INSUFFICIENT_ENTROPY; goto exit; }
        p += hl;
        if (hash3(ha, salt, salt_length, NULL, 0, NULL, 0, p) != 0) { st = PSA_ERROR_HARDWARE_FAILURE; goto exit; }
        p += hl;
        p += k - input_length - 2 * hl - 2;                     /* PS of zeros */
        *p++ = 0x01;
        if (input_length != 0) { memcpy(p, input, input_length); }
        if (mgf_mask(em + hl + 1, k - hl - 1, em + 1, hl, ha) != 0 || mgf_mask(em + 1, hl, em + hl + 1, k - hl - 1, ha) != 0) {
            st = PSA_ERROR_HARDWARE_FAILURE;
            goto exit;
        }
    }
    rc = pub_raw(rsa, em, output);
    st = rc_to_status(rc);
    if (st == PSA_SUCCESS) { *output_length = k; }
    else if (st != PSA_ERROR_NOT_SUPPORTED) { mbedtls_platform_zeroize(output, k); }
exit:
    mbedtls_platform_zeroize(em, sizeof(em));
    rsa_release(rsa);
    TI_PSA_RET(ASYMMETRIC_ENCRYPT, st);
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg; (void) input; (void) input_length; (void) salt;
    (void) salt_length; (void) output; (void) output_size; (void) output_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_asymmetric_decrypt(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                       psa_algorithm_t alg, const uint8_t *input, size_t input_length, const uint8_t *salt,
                                       size_t salt_length, uint8_t *output, size_t output_size, size_t *output_length)
{
    TI_PSA_STAT_CALL(ASYMMETRIC_DECRYPT);
#if TI_PSA_DRV_RSA
    mbedtls_rsa_context *rsa;
    uint8_t buf[RSA_BUF];
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t k;
    int rc;

    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_RSA_KEY_PAIR || !(alg == PSA_ALG_RSA_PKCS1V15_CRYPT || PSA_ALG_IS_RSA_OAEP(alg))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    rsa = rsa_load(PSA_KEY_TYPE_RSA_KEY_PAIR, key_buffer, key_buffer_size);
    if (rsa == NULL) { return PSA_ERROR_NOT_SUPPORTED; }
    k = mbedtls_rsa_get_len(rsa);
    if (!priv_ok(rsa) || input_length != k || k < 16) { goto exit; }
    if (alg != PSA_ALG_RSA_PKCS1V15_CRYPT) {
        size_t hl = hash_len(PSA_ALG_RSA_OAEP_GET_HASH(alg));
        if (hl == 0 || 2 * hl + 2 > k) { goto exit; }
    }
    rc = priv_raw(rsa, input, buf);
    if (rc != 0) {
        st = rc_to_status(rc);
        goto exit;
    }
    if (alg == PSA_ALG_RSA_PKCS1V15_CRYPT) {
        st = (psa_status_t) ct_v15_unpadding(buf, k, output, output_size, output_length);
    } else {
        st = (psa_status_t) ct_oaep_unpadding(buf, k, PSA_ALG_RSA_OAEP_GET_HASH(alg), salt, salt_length, output, output_size, output_length);
    }
exit:
    mbedtls_platform_zeroize(buf, sizeof(buf));
    rsa_release(rsa);
    TI_PSA_RET(ASYMMETRIC_DECRYPT, st);
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg; (void) input; (void) input_length; (void) salt;
    (void) salt_length; (void) output; (void) output_size; (void) output_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}
