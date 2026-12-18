/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * Elliptic curve point multiplication on the AM263Px PKA (EIP-29T2), through the SDK AsymCrypt_EcdhGenSharedSecret (ECpMULxyz, projective
 * result converted to affine by the driver) and, for Curve25519 / Curve448, PKA_ECMontMultiply (Montgomery ladder, x only).  Derived from
 * engines_3_6/ecdh_pka.c.  The scalar and the result are wiped from the operand buffers and the PKA RAM before the lock is released.
 */
#include "psa_driver/ti_psa_pka.h"

#if TI_PSA_HAVE_R5F_PKA_RNG
#include <string.h>
#include "mbedtls/platform_util.h"
#include <security_common/drivers/crypto/pka/pka.h>

#define PKA_RAM_WORDS       (1024U)

static uint32_t s_k[ECDSA_MAX_LENGTH];
static struct AsymCrypt_ECPoint s_pub, s_res;

static void wipe(void)
{
    mbedtls_platform_zeroize(s_k, sizeof(s_k));
    mbedtls_platform_zeroize(&s_pub, sizeof(s_pub));
    mbedtls_platform_zeroize(&s_res, sizeof(s_res));
    ti_pka_wipe_ram(PKA_RAM_WORDS);
}

int ti_pka_ecp_mul(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R, const mbedtls_mpi *k, const mbedtls_ecp_point *P)
{
    int ret;
    uint32_t words;
    struct AsymCrypt_ECPrimeCurveP *cp;

    if (!ti_pka_ecp_supported(grp)) {
        return TI_PKA_NOT_APPLICABLE;
    }
    words = ti_pka_mpi_words(&grp->P);
    /* the engine takes 1 < k (<= n) and an affine point inside the field */
    if (mbedtls_mpi_cmp_int(k, 1) <= 0 || mbedtls_mpi_cmp_mpi(k, &grp->N) >= 0 || P->X.p == NULL || P->Y.p == NULL || P->Z.p == NULL ||
        mbedtls_mpi_cmp_int(&P->Z, 1) != 0 || P->X.s < 0 || P->Y.s < 0 || mbedtls_mpi_cmp_mpi(&P->X, &grp->P) >= 0 ||
        mbedtls_mpi_cmp_mpi(&P->Y, &grp->P) >= 0) {
        return TI_PKA_NOT_APPLICABLE;
    }
    if ((ret = ti_pka_lock()) != 0) {
        return ret;
    }
    if ((ret = ti_pka_open_locked()) != 0) {
        ti_pka_unlock();
        return ret;
    }
    if ((cp = ti_pka_load_curve(grp, words)) == NULL) {
        ret = TI_PKA_NOT_APPLICABLE;
        goto out;
    }
    ti_pka_mpi_to_bn(s_k, ti_pka_mpi_words(k), k);
    ti_pka_mpi_to_bn(s_pub.x, words, &P->X);
    ti_pka_mpi_to_bn(s_pub.y, words, &P->Y);
    if (AsymCrypt_EcdhGenSharedSecret(ti_pka_handle, cp, s_k, &s_pub, &s_res, 0U) != ASYM_CRYPT_RETURN_SUCCESS ||
        s_res.x[0] > words || s_res.y[0] > words) {
        ret = TI_PKA_HW_ERR;
        goto out;
    }
    if ((ret = ti_pka_bn_to_mpi(&R->X, s_res.x, s_res.x[0])) == 0 && (ret = ti_pka_bn_to_mpi(&R->Y, s_res.y, s_res.y[0])) == 0) {
        ret = mbedtls_mpi_lset(&R->Z, 1);
    }
out:
    wipe();
    ti_pka_unlock();
    return ret;
}

/* SDK entry point (pka.c); not declared in a header */
AsymCrypt_Return_t PKA_ECMontMultiply(AsymCrypt_Handle handle, const struct AsymCrypt_ECMontCurveP *cp,
                                      const struct AsymCrypt_ECPoint *P, const uint32_t k[EC_PARAM_MAXLEN],
                                      const Bool ySkip, struct AsymCrypt_ECPoint *Result);

static struct AsymCrypt_ECMontCurveP s_mcp;

/* Points of small order: the ladder ends with Z = 0 and the engine HANGS in the final inversion (found on the board: X25519 with the peer value 1).
 * X25519 (cofactor 8): u = 0, 1, p-1 and the two points of order 8; X448 (cofactor 4): 0, 1, p-1.  The builtin software rejects the all-zero
 * result of these, so they go there. */
static int mont_low_order(const mbedtls_ecp_group *grp, const mbedtls_mpi *x)
{
    static const char *const c25519[] = {
        "B8495F16056286FDB1329CEB8D09DA6AC49FF1FAE35616AEB8413B7C7AEBE0",
        "57119FD0DD4E22D8868E1C58C45C44045BEF839C55B1D0B1248C50A3BC959C5F",
    };
    mbedtls_mpi t;
    int low = 0;
    if (mbedtls_mpi_cmp_int(x, 0) == 0 || mbedtls_mpi_cmp_int(x, 1) == 0) { return 1; }
    mbedtls_mpi_init(&t);
    if (mbedtls_mpi_sub_int(&t, &grp->P, 1) != 0 || mbedtls_mpi_cmp_mpi(x, &t) == 0) { low = 1; }
    if (!low && grp->id == MBEDTLS_ECP_DP_CURVE25519) {
        for (unsigned i = 0; i < 2 && !low; i++) {
            if (mbedtls_mpi_read_string(&t, 16, c25519[i]) != 0 || mbedtls_mpi_cmp_mpi(x, &t) == 0) { low = 1; }
        }
    }
    mbedtls_mpi_free(&t);
    return low;
}

/* The driver reduces k modulo cp->order before the ladder, which is wrong for X25519 / X448 (the clamped scalar is used as it is, and a point
 * may have a small-order component).  Pass 2^(nbits+1) - 1 as the "order": every clamped scalar is below it, so the reduction is the identity. */
int ti_pka_ecp_mont(const mbedtls_ecp_group *grp, mbedtls_mpi *Xout, const mbedtls_mpi *k, const mbedtls_mpi *X)
{
    int ret;
    uint32_t words;
    mbedtls_mpi m, x, a;

    if ((grp->id != MBEDTLS_ECP_DP_CURVE25519 && grp->id != MBEDTLS_ECP_DP_CURVE448) || grp->P.p == NULL) {
        return TI_PKA_NOT_APPLICABLE;
    }
    words = ti_pka_mpi_words(&grp->P);
    if (words > EC_PARAM_MAXLEN - 2U) {
        return TI_PKA_NOT_APPLICABLE;
    }
    /* a non-canonical u (>= p): the builtin software decides (it does not reduce it and ends in an error for such inputs) */
    if (mbedtls_mpi_cmp_mpi(X, &grp->P) >= 0) {
        return TI_PKA_NOT_APPLICABLE;
    }
    mbedtls_mpi_init(&m); mbedtls_mpi_init(&x); mbedtls_mpi_init(&a);
    /* m = 2^(nbits+1) - 1 (mbedTLS' nbits is 254 / 447: the clamped private value has nbits + 1 bits); k must be below it; X < p */
    if ((ret = mbedtls_mpi_lset(&m, 1)) != 0 || (ret = mbedtls_mpi_shift_l(&m, grp->nbits + 1U)) != 0 ||
        (ret = mbedtls_mpi_sub_int(&m, &m, 1)) != 0 || (ret = mbedtls_mpi_mod_mpi(&x, X, &grp->P)) != 0) {
        goto out_nolock;
    }
    if (mbedtls_mpi_cmp_int(k, 1) <= 0 || mbedtls_mpi_cmp_mpi(k, &m) >= 0 || mont_low_order(grp, &x)) {
        ret = TI_PKA_NOT_APPLICABLE;
        goto out_nolock;
    }
    /* mbedTLS keeps a24 = (A + 2) / 4 in grp->A; the SDK takes the curve's A (486662 / 156326) */
    if ((ret = mbedtls_mpi_mul_int(&a, &grp->A, 4)) != 0 || (ret = mbedtls_mpi_sub_int(&a, &a, 2)) != 0) {
        goto out_nolock;
    }
    if ((ret = ti_pka_lock()) != 0) {
        goto out_nolock;
    }
    if ((ret = ti_pka_open_locked()) != 0) {
        goto out;
    }
    ti_pka_mpi_to_bn(s_mcp.prime, words, &grp->P);
    ti_pka_mpi_to_bn(s_mcp.order, words, &m);
    ti_pka_mpi_to_bn(s_mcp.A, words, &a);
    ti_pka_mpi_to_bn(s_k, words, k);
    ti_pka_mpi_to_bn(s_pub.x, words, &x);
    if (PKA_ECMontMultiply(ti_pka_handle, &s_mcp, &s_pub, s_k, TRUE, &s_res) != ASYM_CRYPT_RETURN_SUCCESS || s_res.x[0] > words) {
        ret = TI_PKA_HW_ERR;
        goto out;
    }
    ret = ti_pka_bn_to_mpi(Xout, s_res.x, s_res.x[0]);
    if (ret == 0 && mbedtls_mpi_cmp_int(Xout, 0) == 0) {
        ret = TI_PKA_NOT_APPLICABLE;      /* the software decides what an all-zero result means */
    }
out:
    wipe();
    ti_pka_unlock();
out_nolock:
    mbedtls_mpi_free(&m); mbedtls_mpi_free(&x); mbedtls_mpi_free(&a);
    return ret;
}

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */
