/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver, ECDH on the PKA: key_agreement for the Weierstrass curves of the PKA (TI_PSA_DRV_ECDH) and X25519 / X448 (TI_PSA_DRV_ECDH_MONT),
 * export_public_key for key pairs (d * G on the PKA, TI_PSA_DRV_KEYGEN).
 *
 * generate_key is NOT offloaded: the builtin generator draws the private key from the PSA random generator and does no point multiplication,
 * so there is nothing for the PKA to do (the public key is derived on export).
 *
 * Montgomery curves: X25519 / X448 as RFC 7748, the private scalar is clamped (the builtin software does the same on read), the peer u of
 * X25519 loses bit 255; a u >= p, a zero scalar bound violation or an all-zero result answer PSA_ERROR_NOT_SUPPORTED so the builtin software decides
 * (the ladder runs with the order bound 2^(nbits+1) - 1, see ti_psa_pka_ecdh.c).  Weierstrass: the peer point is checked on the curve
 * (mbedtls_ecp_check_pubkey) and the shared secret is the x coordinate.  The private scalar and all intermediates are zeroized.
 */
#include "psa_driver/ti_psa_pka.h"
#include <string.h>
#include "mbedtls/platform_util.h"
#include "psa_util_internal.h"
#include "psa_driver/ti_psa_int.h"

#if TI_PSA_DRV_ECDH || TI_PSA_DRV_ECDH_MONT || TI_PSA_DRV_KEYGEN
static int group_of(const psa_key_attributes_t *attributes, mbedtls_ecp_group *grp)
{
    mbedtls_ecp_group_id id = mbedtls_ecc_group_from_psa(PSA_KEY_TYPE_ECC_GET_FAMILY(psa_get_key_type(attributes)), psa_get_key_bits(attributes));
    return id != MBEDTLS_ECP_DP_NONE && mbedtls_ecp_group_load(grp, id) == 0;
}

static int is_mont(const mbedtls_ecp_group *grp)
{
    return grp->id == MBEDTLS_ECP_DP_CURVE25519 || grp->id == MBEDTLS_ECP_DP_CURVE448;
}

/* clamped private scalar (little endian bytes in, mpi out) */
static int mont_scalar(const mbedtls_ecp_group *grp, mbedtls_mpi *k, const uint8_t *key, size_t n)
{
    uint8_t b[56];
    int rc;
    if (n != (grp->id == MBEDTLS_ECP_DP_CURVE25519 ? 32U : 56U)) { return -1; }
    memcpy(b, key, n);
    if (grp->id == MBEDTLS_ECP_DP_CURVE25519) { b[0] &= 248; b[31] &= 127; b[31] |= 64; }
    else { b[0] &= 252; b[55] |= 128; }
    rc = mbedtls_mpi_read_binary_le(k, b, n);
    mbedtls_platform_zeroize(b, sizeof(b));
    return rc;
}
#endif

psa_status_t ti_psa_key_agreement(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                  psa_algorithm_t alg, const uint8_t *peer_key, size_t peer_key_length, uint8_t *shared_secret,
                                  size_t shared_secret_size, size_t *shared_secret_length)
{
    TI_PSA_STAT_CALL(KEY_AGREEMENT);
#if TI_PSA_DRV_ECDH || TI_PSA_DRV_ECDH_MONT
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q, R;
    mbedtls_mpi d, u, xr;
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t n;
    int rc;

    if (alg != PSA_ALG_ECDH || psa_get_key_type(attributes) != PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_KEY_TYPE_ECC_GET_FAMILY(psa_get_key_type(attributes)))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    mbedtls_ecp_group_init(&grp); mbedtls_ecp_point_init(&Q); mbedtls_ecp_point_init(&R);
    mbedtls_mpi_init(&d); mbedtls_mpi_init(&u); mbedtls_mpi_init(&xr);
    if (!group_of(attributes, &grp)) { goto exit; }
    n = (grp.nbits + 7) / 8;
    if (is_mont(&grp)) {
#if TI_PSA_DRV_ECDH_MONT
        n = (grp.id == MBEDTLS_ECP_DP_CURVE25519) ? 32 : 56;
        if (key_buffer_size != n || peer_key_length != n || shared_secret_size < n) { goto exit; }
        if (mont_scalar(&grp, &d, key_buffer, n) != 0) { goto exit; }
        {
            uint8_t pb[56];
            memcpy(pb, peer_key, n);
            if (grp.id == MBEDTLS_ECP_DP_CURVE25519) { pb[31] &= 0x7F; }
            rc = mbedtls_mpi_read_binary_le(&u, pb, n);
            mbedtls_platform_zeroize(pb, sizeof(pb));
            if (rc != 0) { goto exit; }
        }
        rc = ti_pka_ecp_mont(&grp, &xr, &d, &u);
        if (rc == 0) {
            if (mbedtls_mpi_write_binary_le(&xr, shared_secret, n) == 0) { *shared_secret_length = n; st = PSA_SUCCESS; }
            else { mbedtls_platform_zeroize(shared_secret, n); st = PSA_ERROR_HARDWARE_FAILURE; }
        } else if (rc != TI_PKA_NOT_APPLICABLE) {
            st = PSA_ERROR_HARDWARE_FAILURE;
        }
#endif
    } else {
#if TI_PSA_DRV_ECDH
        if (!ti_pka_ecp_supported(&grp)) { goto exit; }
        if (key_buffer_size != n || peer_key_length != 2 * n + 1 || peer_key[0] != 0x04 || shared_secret_size < n) { goto exit; }
        if (mbedtls_mpi_read_binary(&d, key_buffer, n) != 0 || mbedtls_mpi_cmp_int(&d, 1) <= 0 || mbedtls_mpi_cmp_mpi(&d, &grp.N) >= 0) { goto exit; }
        if (mbedtls_ecp_point_read_binary(&grp, &Q, peer_key, peer_key_length) != 0 || mbedtls_ecp_check_pubkey(&grp, &Q) != 0) { goto exit; }
        rc = ti_pka_ecp_mul(&grp, &R, &d, &Q);
        if (rc == 0) {
            if (mbedtls_mpi_write_binary(&R.X, shared_secret, n) == 0) { *shared_secret_length = n; st = PSA_SUCCESS; }
            else { mbedtls_platform_zeroize(shared_secret, n); st = PSA_ERROR_HARDWARE_FAILURE; }
        } else if (rc != TI_PKA_NOT_APPLICABLE) {
            st = PSA_ERROR_HARDWARE_FAILURE;
        }
#endif
    }
exit:
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&u); mbedtls_mpi_free(&xr);
    mbedtls_ecp_point_free(&Q); mbedtls_ecp_point_free(&R); mbedtls_ecp_group_free(&grp);
    TI_PSA_RET(KEY_AGREEMENT, st);
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) alg; (void) peer_key; (void) peer_key_length;
    (void) shared_secret; (void) shared_secret_size; (void) shared_secret_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

/* public key of a key pair, in the PSA export format; non-zero when the driver could not do it */
psa_status_t ti_psa_export_public_key(const psa_key_attributes_t *attributes, const uint8_t *key_buffer, size_t key_buffer_size,
                                      uint8_t *data, size_t data_size, size_t *data_length)
{
    TI_PSA_STAT_CALL(EXPORT_PUBLIC_KEY);
#if TI_PSA_DRV_KEYGEN
    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi d, x;
    psa_status_t st = PSA_ERROR_NOT_SUPPORTED;
    size_t n;
    int rc;

    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_KEY_TYPE_ECC_GET_FAMILY(psa_get_key_type(attributes)))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    mbedtls_ecp_group_init(&grp); mbedtls_ecp_point_init(&Q); mbedtls_mpi_init(&d); mbedtls_mpi_init(&x);
    if (!group_of(attributes, &grp)) { goto exit; }
    if (is_mont(&grp)) {
#if TI_PSA_DRV_ECDH_MONT
        n = (grp.id == MBEDTLS_ECP_DP_CURVE25519) ? 32 : 56;
        if (key_buffer_size != n || data_size < n || mont_scalar(&grp, &d, key_buffer, n) != 0) { goto exit; }
        if (mbedtls_mpi_lset(&x, grp.id == MBEDTLS_ECP_DP_CURVE25519 ? 9 : 5) != 0) { goto exit; }
        rc = ti_pka_ecp_mont(&grp, &Q.X, &d, &x);
        if (rc == 0) {
            if (mbedtls_mpi_write_binary_le(&Q.X, data, n) == 0) { *data_length = n; st = PSA_SUCCESS; }
            else { st = PSA_ERROR_HARDWARE_FAILURE; }
        } else if (rc != TI_PKA_NOT_APPLICABLE) {
            st = PSA_ERROR_HARDWARE_FAILURE;
        }
#endif
    } else {
        n = (grp.nbits + 7) / 8;
        if (!ti_pka_ecp_supported(&grp) || key_buffer_size != n || data_size < 2 * n + 1) { goto exit; }
        if (mbedtls_mpi_read_binary(&d, key_buffer, n) != 0 || mbedtls_mpi_cmp_int(&d, 1) <= 0 || mbedtls_mpi_cmp_mpi(&d, &grp.N) >= 0) { goto exit; }
        rc = ti_pka_ecp_mul(&grp, &Q, &d, &grp.G);
        if (rc == 0) {
            data[0] = 0x04;
            if (mbedtls_mpi_write_binary(&Q.X, data + 1, n) == 0 && mbedtls_mpi_write_binary(&Q.Y, data + 1 + n, n) == 0) {
                *data_length = 2 * n + 1;
                st = PSA_SUCCESS;
            } else {
                st = PSA_ERROR_HARDWARE_FAILURE;
            }
        } else if (rc != TI_PKA_NOT_APPLICABLE) {
            st = PSA_ERROR_HARDWARE_FAILURE;
        }
    }
exit:
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&x);
    mbedtls_ecp_point_free(&Q); mbedtls_ecp_group_free(&grp);
    TI_PSA_RET(EXPORT_PUBLIC_KEY, st);
#else
    (void) attributes; (void) key_buffer; (void) key_buffer_size; (void) data; (void) data_size; (void) data_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}
