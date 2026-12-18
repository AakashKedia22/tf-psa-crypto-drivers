/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * RSA public op and CRT private op on the AM263Px PKA (EIP-29T2) through the SDK AsymCrypt_RSAPublic / AsymCrypt_RSAPrivate.  Derived from
 * engines_3_6/rsa_pka.c.  Operands are kept in static buffers under the PKA lock and wiped, together with the used PKA RAM, after every
 * private operation.  Blinding and the result check belong to the caller (ti_psa_rsa.c).
 */
#include "psa_driver/ti_psa_pka.h"

#if TI_PSA_HAVE_R5F_PKA_RNG
#include <string.h>
#include "mbedtls/platform_util.h"
#include <security_common/drivers/crypto/pka/pka.h>

#define PKA_RAM_WORDS       (1024U)
#define PKA_MIN_N_BITS      128U
#define PKA_MAX_WORDS       (RSA_MAX_LENGTH - 1U)       /* 129 words: RSA-4096 fits */

static struct AsymCrypt_RSAPubkey  s_pub;
static struct AsymCrypt_RSAPrivkey s_priv;
static uint32_t s_m[RSA_MAX_LENGTH];
static uint32_t s_res[RSA_MAX_LENGTH];

int ti_pka_rsa_public(mbedtls_mpi *R, const mbedtls_mpi *A, const mbedtls_mpi *E, const mbedtls_mpi *N)
{
    int ret;
    size_t nbits = mbedtls_mpi_bitlen(N), ebits = mbedtls_mpi_bitlen(E);
    uint32_t nw;

    if (nbits < PKA_MIN_N_BITS || (uint32_t) ((nbits + 31U) / 32U) > PKA_MAX_WORDS || mbedtls_mpi_get_bit(N, 0) == 0 || ebits == 0 ||
        ebits > 64 || mbedtls_mpi_cmp_int(A, 0) <= 0 || mbedtls_mpi_cmp_mpi(A, N) >= 0 || N->s < 0) {
        return TI_PKA_NOT_APPLICABLE;
    }
    nw = (uint32_t) ((nbits + 31U) / 32U);
    if ((ret = ti_pka_lock()) != 0) {
        return ret;
    }
    if ((ret = ti_pka_open_locked()) != 0) {
        ti_pka_unlock();
        return ret;
    }
    ti_pka_mpi_to_bn(s_pub.n, nw, N);
    ti_pka_mpi_to_bn(s_pub.e, ti_pka_mpi_words(E), E);
    ti_pka_mpi_to_bn(s_m, nw, A);
    if (AsymCrypt_RSAPublic(ti_pka_handle, s_m, &s_pub, s_res) != ASYM_CRYPT_RETURN_SUCCESS || s_res[0] > nw + 1U) {
        ret = TI_PKA_HW_ERR;
    } else {
        ret = ti_pka_bn_to_mpi(R, s_res, s_res[0]);
    }
    ti_pka_unlock();
    return ret;
}

int ti_pka_rsa_crt(mbedtls_mpi *R, const mbedtls_mpi *A, const mbedtls_mpi *P, const mbedtls_mpi *Q, const mbedtls_mpi *DP,
                   const mbedtls_mpi *DQ, const mbedtls_mpi *QP)
{
    int ret, cmp;
    const mbedtls_mpi *p = P, *q = Q, *dp = DP, *dq = DQ;
    mbedtls_mpi qinv;
    uint32_t size;

    if (P->s < 0 || Q->s < 0 || mbedtls_mpi_get_bit(P, 0) == 0 || mbedtls_mpi_get_bit(Q, 0) == 0 || ti_pka_mpi_words(P) < 2U ||
        ti_pka_mpi_words(Q) < 2U || ti_pka_mpi_words(P) > 64U || ti_pka_mpi_words(Q) > 64U || mbedtls_mpi_cmp_int(A, 0) <= 0 ||
        (cmp = mbedtls_mpi_cmp_mpi(P, Q)) == 0) {
        return TI_PKA_NOT_APPLICABLE;
    }
    mbedtls_mpi_init(&qinv);
    if (cmp < 0) {
        /* the engine wants P > Q: swap the primes and their CRT exponents, QP' = P^-1 mod Q (from Q*QP - 1 = k*P: P^-1 = -k mod Q) */
        mbedtls_mpi k;
        p = Q; q = P; dp = DQ; dq = DP;
        mbedtls_mpi_init(&k);
        ret = mbedtls_mpi_mul_mpi(&k, Q, QP);
        if (ret == 0) { ret = mbedtls_mpi_sub_int(&k, &k, 1); }
        if (ret == 0) { ret = mbedtls_mpi_div_mpi(&k, &qinv, &k, P); }
        if (ret == 0 && mbedtls_mpi_cmp_int(&qinv, 0) != 0) { ret = MBEDTLS_ERR_MPI_BAD_INPUT_DATA; }
        if (ret == 0) { ret = mbedtls_mpi_mod_mpi(&k, &k, Q); }
        if (ret == 0) { ret = mbedtls_mpi_sub_mpi(&qinv, Q, &k); }
        if (ret == 0) { ret = mbedtls_mpi_mod_mpi(&qinv, &qinv, Q); }
        mbedtls_mpi_free(&k);
        if (ret != 0) {
            mbedtls_mpi_free(&qinv);
            return TI_PKA_NOT_APPLICABLE;   /* inconsistent key data: software decides */
        }
    } else if ((ret = mbedtls_mpi_copy(&qinv, QP)) != 0) {
        mbedtls_mpi_free(&qinv);
        return ret;
    }
    size = ti_pka_mpi_words(p);
    if (ti_pka_mpi_words(q) > size || ti_pka_mpi_words(dp) > size || ti_pka_mpi_words(dq) > size || ti_pka_mpi_words(&qinv) > size ||
        ti_pka_mpi_words(A) > 2U * size) {
        mbedtls_mpi_free(&qinv);
        return TI_PKA_NOT_APPLICABLE;
    }
    if ((ret = ti_pka_lock()) != 0) {
        mbedtls_mpi_free(&qinv);
        return ret;
    }
    if ((ret = ti_pka_open_locked()) != 0) {
        goto done;
    }
    memset(&s_priv, 0, sizeof(s_priv));
    ti_pka_mpi_to_bn(s_priv.p, size, p);
    ti_pka_mpi_to_bn(s_priv.q, ti_pka_mpi_words(q), q);
    ti_pka_mpi_to_bn(s_priv.dp, ti_pka_mpi_words(dp), dp);
    ti_pka_mpi_to_bn(s_priv.dq, ti_pka_mpi_words(dq), dq);
    ti_pka_mpi_to_bn(s_priv.coefficient, ti_pka_mpi_words(&qinv), &qinv);
    ti_pka_mpi_to_bn(s_m, ti_pka_mpi_words(A), A);
    if (AsymCrypt_RSAPrivate(ti_pka_handle, s_m, &s_priv, s_res) != ASYM_CRYPT_RETURN_SUCCESS) {
        ret = TI_PKA_HW_ERR;
    } else {
        ret = ti_pka_bn_to_mpi(R, s_res, s_res[0]);
    }
done:
    mbedtls_platform_zeroize(&s_priv, sizeof(s_priv));
    mbedtls_platform_zeroize(s_m, sizeof(s_m));
    mbedtls_platform_zeroize(s_res, sizeof(s_res));
    if (ti_pka_handle != NULL) {
        ti_pka_wipe_ram(PKA_RAM_WORDS);
    }
    ti_pka_unlock();
    mbedtls_mpi_free(&qinv);
    return ret;
}

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */
