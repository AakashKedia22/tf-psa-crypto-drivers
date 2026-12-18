/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 * Portions derived from Mbed TLS library/ecdsa.c (RFC 6979 nonce derivation, hash to integer), Copyright The Mbed TLS Contributors,
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 *
 * TI PSA driver, ECDSA on the PKA: sign_hash / verify_hash for the Weierstrass curves of the PKA (secp256r1 / 384r1 / 521r1, secp256k1,
 * brainpoolP256r1 / 384r1 / 512r1).
 *
 * Nonce (user decision 2026-12-15, both variants offloaded):
 *   - PSA_ALG_DETERMINISTIC_ECDSA: RFC 6979, derived here exactly like the builtin signer: HMAC-DRBG over the algorithm's hash seeded with
 *     the private key and the reduced hash, k = mbedtls_mpi_random(1, n) from that DRBG (so the rejection loop is the RFC's); the HMAC runs
 *     over the hash driver (SHA engine) when it is enabled.  The PKA gets k as an operand.
 *   - PSA_ALG_ECDSA / PSA_ALG_ECDSA_ANY: k from the PSA random generator (CTR_DRBG seeded by the TRNG entropy source), NOT from the
 *     engine's own TRNG path.
 * The private key, the nonce and the DRBG state are zeroized.  A signature whose r or s the engine reports as zero (probability 2^-256) is
 * retried with the next nonce.
 */
#include "psa_driver/ti_psa_pka.h"
#include <string.h>
#include "mbedtls/platform_util.h"
#include "mbedtls/md.h"
#if defined(MBEDTLS_HMAC_DRBG_C)
#include "mbedtls/private/hmac_drbg.h"   /* RFC 6979 nonce: only with deterministic ECDSA (MBEDTLS_HMAC_DRBG_C), otherwise NOT_SUPPORTED */
#endif
#include "psa_util_internal.h"
#include "psa_driver/ti_psa_int.h"

#if TI_PSA_DRV_ECDSA

static int ti_rng(void *p, unsigned char *b, size_t n)
{
    (void) p;
    return psa_generate_random(b, n) == PSA_SUCCESS ? 0 : -1;
}

static mbedtls_md_type_t md_of(psa_algorithm_t h)
{
    switch (h) {
        case PSA_ALG_SHA_224: return MBEDTLS_MD_SHA224;
        case PSA_ALG_SHA_256: return MBEDTLS_MD_SHA256;
        case PSA_ALG_SHA_384: return MBEDTLS_MD_SHA384;
        case PSA_ALG_SHA_512: return MBEDTLS_MD_SHA512;
        case PSA_ALG_SHA_1:   return MBEDTLS_MD_SHA1;
        default: return MBEDTLS_MD_NONE;
    }
}

/* leftmost bits of the hash as an integer reduced mod n (ecdsa.c derive_mpi) */
static int derive_mpi(const mbedtls_ecp_group *grp, mbedtls_mpi *x, const uint8_t *buf, size_t blen)
{
    int ret;
    size_t n_size = (grp->nbits + 7) / 8;
    size_t use_size = blen > n_size ? n_size : blen;
    if ((ret = mbedtls_mpi_read_binary(x, buf, use_size)) != 0) { return ret; }
    if (use_size * 8 > grp->nbits && (ret = mbedtls_mpi_shift_r(x, use_size * 8 - grp->nbits)) != 0) { return ret; }
    if (mbedtls_mpi_cmp_mpi(x, &grp->N) >= 0) { ret = mbedtls_mpi_sub_mpi(x, x, &grp->N); }
    return ret;
}

/* 1 = this driver does the curve: group loaded into grp (caller frees) */
static int group_of(const psa_key_attributes_t *attributes, mbedtls_ecp_group *grp)
{
    mbedtls_ecp_group_id id = mbedtls_ecc_group_from_psa(PSA_KEY_TYPE_ECC_GET_FAMILY(psa_get_key_type(attributes)), psa_get_key_bits(attributes));
    if (id == MBEDTLS_ECP_DP_NONE || mbedtls_ecp_group_load(grp, id) != 0) { return 0; }
    if (!ti_pka_ecp_supported(grp)) { return 0; }
    return 1;
}
#endif /* TI_PSA_DRV_ECDSA */

psa_status_t ti_ecdsa_sign_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                                const uint8_t *hash, size_t hash_length, uint8_t *signature, size_t signature_size,
                                size_t *signature_length)
{
#if TI_PSA_DRV_ECDSA
    mbedtls_ecp_group grp;
    mbedtls_mpi d, k, e, r, s;
#if defined(MBEDTLS_HMAC_DRBG_C)
    mbedtls_hmac_drbg_context drbg;
#endif
    uint8_t data[2 * 66];
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t n;
    int rc = 0, det, attempt;
    psa_algorithm_t ha = PSA_ALG_SIGN_GET_HASH(alg);

    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_KEY_TYPE_ECC_GET_FAMILY(psa_get_key_type(attributes))) ||
        !PSA_ALG_IS_ECDSA(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    det = PSA_ALG_IS_DETERMINISTIC_ECDSA(alg);
#if !defined(MBEDTLS_HMAC_DRBG_C)
    if (det) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
#endif
    if (det && md_of(ha) == MBEDTLS_MD_NONE) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d); mbedtls_mpi_init(&k); mbedtls_mpi_init(&e); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
#if defined(MBEDTLS_HMAC_DRBG_C)
    mbedtls_hmac_drbg_init(&drbg);
#endif
    if (!group_of(attributes, &grp)) { goto exit; }
    n = (grp.nbits + 7) / 8;
    if (key_len != n || signature_size < 2 * n) { goto exit; }
    if (mbedtls_mpi_read_binary(&d, key, key_len) != 0 || mbedtls_mpi_cmp_int(&d, 0) <= 0 || mbedtls_mpi_cmp_mpi(&d, &grp.N) >= 0) { goto exit; }
    if (derive_mpi(&grp, &e, hash, hash_length) != 0) { goto exit; }

#if defined(MBEDTLS_HMAC_DRBG_C)
    if (det) {
        const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(md_of(ha));
        mbedtls_mpi h;
        if (mi == NULL) { goto exit; }
        mbedtls_mpi_init(&h);
        rc = mbedtls_mpi_write_binary(&d, data, n);
        if (rc == 0) { rc = mbedtls_mpi_write_binary(&e, data + n, n); }
        if (rc == 0) { rc = mbedtls_hmac_drbg_seed_buf(&drbg, mi, data, 2 * n); }
        mbedtls_platform_zeroize(data, sizeof(data));
        mbedtls_mpi_free(&h);
        if (rc != 0) { st = PSA_ERROR_HARDWARE_FAILURE; goto exit; }
    }
#endif
    st = PSA_ERROR_HARDWARE_FAILURE;
    for (attempt = 0; attempt < 8; attempt++) {
#if defined(MBEDTLS_HMAC_DRBG_C)
        rc = det ? mbedtls_mpi_random(&k, 1, &grp.N, mbedtls_hmac_drbg_random, &drbg) : mbedtls_mpi_random(&k, 1, &grp.N, ti_rng, NULL);
#else
        rc = mbedtls_mpi_random(&k, 1, &grp.N, ti_rng, NULL);
#endif
        if (rc != 0) { break; }
        rc = ti_pka_ecdsa_sign(&grp, &r, &s, &d, &k, &e);
        if (rc == 0 && (mbedtls_mpi_cmp_int(&r, 0) == 0 || mbedtls_mpi_cmp_int(&s, 0) == 0)) { rc = TI_PKA_HW_ERR; continue; }
        break;
    }
    if (rc == TI_PKA_NOT_APPLICABLE) { st = PSA_ERROR_NOT_SUPPORTED; goto exit; }
    if (rc == 0 && mbedtls_mpi_write_binary(&r, signature, n) == 0 && mbedtls_mpi_write_binary(&s, signature + n, n) == 0) {
        *signature_length = 2 * n;
        st = PSA_SUCCESS;
    } else {
        mbedtls_platform_zeroize(signature, 2 * n);
    }
exit:
#if defined(MBEDTLS_HMAC_DRBG_C)
    mbedtls_hmac_drbg_free(&drbg);
#endif
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&k); mbedtls_mpi_free(&e); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&grp);
    return st;
#else
    (void) attributes; (void) key; (void) key_len; (void) alg; (void) hash; (void) hash_length; (void) signature; (void) signature_size;
    (void) signature_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_ecdsa_verify_hash(const psa_key_attributes_t *attributes, const uint8_t *key, size_t key_len, psa_algorithm_t alg,
                                  const uint8_t *hash, size_t hash_length, const uint8_t *signature, size_t signature_length)
{
#if TI_PSA_DRV_ECDSA
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi e, r, s;
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t n;
    int rc;

    int pair = PSA_KEY_TYPE_IS_ECC_KEY_PAIR(psa_get_key_type(attributes));
    if (!PSA_ALG_IS_ECDSA(alg) || !(pair ? TI_PSA_DRV_KEYGEN : PSA_KEY_TYPE_IS_ECC_PUBLIC_KEY(psa_get_key_type(attributes)))) {
        return PSA_ERROR_NOT_SUPPORTED;      /* key pairs need the public key derivation on the PKA (TI_PSA_DRV_KEYGEN) */
    }
    mbedtls_ecp_group_init(&grp); mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&e); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
    if (!group_of(attributes, &grp)) { goto exit; }
    n = (grp.nbits + 7) / 8;
    if (signature_length != 2 * n) { goto exit; }
    if (pair) {
        mbedtls_mpi d;
        mbedtls_mpi_init(&d);
        rc = (key_len == n && mbedtls_mpi_read_binary(&d, key, n) == 0 && mbedtls_mpi_cmp_int(&d, 1) > 0 &&
              mbedtls_mpi_cmp_mpi(&d, &grp.N) < 0) ? ti_pka_ecp_mul(&grp, &Q, &d, &grp.G) : TI_PKA_NOT_APPLICABLE;
        mbedtls_mpi_free(&d);
        if (rc != 0) { if (rc != TI_PKA_NOT_APPLICABLE) { st = PSA_ERROR_HARDWARE_FAILURE; } goto exit; }
    } else {
        if (key_len != 2 * n + 1 || key[0] != 0x04) { goto exit; }
        if (mbedtls_ecp_point_read_binary(&grp, &Q, key, key_len) != 0 || mbedtls_ecp_check_pubkey(&grp, &Q) != 0) { goto exit; }
    }
    if (mbedtls_mpi_read_binary(&r, signature, n) != 0 || mbedtls_mpi_read_binary(&s, signature + n, n) != 0 ||
        mbedtls_mpi_cmp_int(&r, 0) <= 0 || mbedtls_mpi_cmp_mpi(&r, &grp.N) >= 0 ||
        mbedtls_mpi_cmp_int(&s, 0) <= 0 || mbedtls_mpi_cmp_mpi(&s, &grp.N) >= 0) { goto exit; }
    if (derive_mpi(&grp, &e, hash, hash_length) != 0) { goto exit; }
    rc = ti_pka_ecdsa_verify(&grp, &Q, &r, &s, &e);
    if (rc == 0) { st = PSA_SUCCESS; }
    else if (rc == MBEDTLS_ERR_ECP_VERIFY_FAILED) { st = PSA_ERROR_INVALID_SIGNATURE; }
    else if (rc == TI_PKA_NOT_APPLICABLE) { st = PSA_ERROR_NOT_SUPPORTED; }
    else { st = PSA_ERROR_HARDWARE_FAILURE; }
exit:
    mbedtls_mpi_free(&e); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
    mbedtls_ecp_point_free(&Q); mbedtls_ecp_group_free(&grp);
    return st;
#else
    (void) attributes; (void) key; (void) key_len; (void) alg; (void) hash; (void) hash_length; (void) signature; (void) signature_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}
