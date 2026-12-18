/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * Curve support check / parameter loading and ECDSA sign / verify on the AM263Px PKA (EIP-29T2) through the SDK AsymCrypt_ECDSASign /
 * AsymCrypt_ECDSAVerify.  Derived from engines_3_6/ecp_pka.c and ecdsa_pka.c.  The engine takes the curve parameters as operands, so every
 * short Weierstrass prime curve of the list below within the engine's size limit (prime of at most 17 words = P-521) runs in hardware.
 *
 * The nonce k is always supplied by the caller (RFC 6979 or the PSA generator): the SDK driver would draw it from the TRNG when k is NULL or
 * zero, which is never allowed here (k = 0 is rejected before).  Operand copies of d and k and the PKA RAM are wiped after every sign.
 */
#include "psa_driver/ti_psa_pka.h"

#if TI_PSA_HAVE_R5F_PKA_RNG
#include <string.h>
#include "mbedtls/platform_util.h"
#include <security_common/drivers/crypto/pka/pka.h>

#define EC_MAX_WORDS        (ECDSA_MAX_LENGTH - 1U)     /* 17 */
#define PKA_RAM_WORDS       (1024U)
#define CURVE_ID_NONE       (0xFFFFFFFFU)               /* "use cp, not a built-in curve id" */

int ti_pka_ecp_supported(const mbedtls_ecp_group *grp)
{
    switch (grp->id) {
        case MBEDTLS_ECP_DP_SECP256R1: case MBEDTLS_ECP_DP_SECP384R1: case MBEDTLS_ECP_DP_SECP521R1: case MBEDTLS_ECP_DP_SECP256K1:
        case MBEDTLS_ECP_DP_BP256R1: case MBEDTLS_ECP_DP_BP384R1: case MBEDTLS_ECP_DP_BP512R1:
            break;
        default:
            return 0;
    }
    if (grp->P.p == NULL || grp->N.p == NULL || grp->G.X.p == NULL) {
        return 0;
    }
    {
        uint32_t pw = ti_pka_mpi_words(&grp->P);
        return pw >= 3U && pw <= EC_MAX_WORDS && pw == ti_pka_mpi_words(&grp->N);
    }
}

static int load_curve_into(struct AsymCrypt_ECPrimeCurveP *cp_, const mbedtls_ecp_group *grp, uint32_t words)
{
    int ret;
    mbedtls_mpi a;

    ti_pka_mpi_to_bn(cp_->prime, words, &grp->P);
    ti_pka_mpi_to_bn(cp_->order, words, &grp->N);
    ti_pka_mpi_to_bn(cp_->b, words, &grp->B);
    ti_pka_mpi_to_bn(cp_->g.x, words, &grp->G.X);
    ti_pka_mpi_to_bn(cp_->g.y, words, &grp->G.Y);
    if (grp->A.p == NULL) {
        /* upstream stores A = -3 as "no A": a = p - 3 */
        mbedtls_mpi_init(&a);
        ret = mbedtls_mpi_sub_int(&a, &grp->P, 3);
        if (ret == 0) {
            ti_pka_mpi_to_bn(cp_->a, words, &a);
        }
        mbedtls_mpi_free(&a);
        return ret;
    }
    if (grp->A.s < 0) {
        mbedtls_mpi_init(&a);
        ret = mbedtls_mpi_add_mpi(&a, &grp->P, &grp->A);
        if (ret == 0) {
            ti_pka_mpi_to_bn(cp_->a, words, &a);
        }
        mbedtls_mpi_free(&a);
        return ret;
    }
    ti_pka_mpi_to_bn(cp_->a, words, &grp->A);
    return 0;
}

/* shared curve parameter buffer (PKA lock held) */
static struct AsymCrypt_ECPrimeCurveP s_cp;

struct AsymCrypt_ECPrimeCurveP *ti_pka_load_curve(const mbedtls_ecp_group *grp, uint32_t words)
{
    return load_curve_into(&s_cp, grp, words) == 0 ? &s_cp : NULL;
}

/* ---- ECDSA --------------------------------------------------------------------------------------------------------------- */

static struct AsymCrypt_ECPoint       s_pub;
static struct AsymCrypt_ECDSASig      s_sig;
static uint32_t s_priv[ECDSA_MAX_LENGTH], s_k[ECDSA_MAX_LENGTH], s_h[ECDSA_MAX_LENGTH];

static void wipe_operands(void)
{
    mbedtls_platform_zeroize(s_priv, sizeof(s_priv));
    mbedtls_platform_zeroize(s_k, sizeof(s_k));
    mbedtls_platform_zeroize(s_h, sizeof(s_h));
    mbedtls_platform_zeroize(&s_sig, sizeof(s_sig));
    ti_pka_wipe_ram(PKA_RAM_WORDS);
}

int ti_pka_ecdsa_sign(const mbedtls_ecp_group *grp, mbedtls_mpi *r, mbedtls_mpi *s, const mbedtls_mpi *d, const mbedtls_mpi *k,
                      const mbedtls_mpi *e)
{
    int ret;
    uint32_t words;
    struct AsymCrypt_ECPrimeCurveP *cp;

    if (!ti_pka_ecp_supported(grp)) {
        return TI_PKA_NOT_APPLICABLE;
    }
    words = ti_pka_mpi_words(&grp->P);
    /* the engine must never invent a nonce itself (that would use the TRNG) */
    if (mbedtls_mpi_cmp_int(k, 0) <= 0 || mbedtls_mpi_cmp_mpi(k, &grp->N) >= 0 || mbedtls_mpi_cmp_int(d, 0) <= 0 ||
        mbedtls_mpi_cmp_mpi(d, &grp->N) >= 0 || mbedtls_mpi_cmp_int(e, 0) < 0 || mbedtls_mpi_cmp_mpi(e, &grp->N) >= 0) {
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
    ti_pka_mpi_to_bn(s_priv, words, d);
    ti_pka_mpi_to_bn(s_k, words, k);
    ti_pka_mpi_to_bn(s_h, words, e);
    if (AsymCrypt_ECDSASign(ti_pka_handle, cp, s_priv, s_k, s_h, &s_sig, CURVE_ID_NONE) != ASYM_CRYPT_RETURN_SUCCESS ||
        s_sig.r[0] > words || s_sig.s[0] > words) {
        ret = TI_PKA_HW_ERR;
        goto out;
    }
    if ((ret = ti_pka_bn_to_mpi(r, s_sig.r, s_sig.r[0])) == 0) {
        ret = ti_pka_bn_to_mpi(s, s_sig.s, s_sig.s[0]);
    }
out:
    wipe_operands();
    ti_pka_unlock();
    return ret;
}

int ti_pka_ecdsa_verify(const mbedtls_ecp_group *grp, const mbedtls_ecp_point *Q, const mbedtls_mpi *r, const mbedtls_mpi *s,
                        const mbedtls_mpi *e)
{
    int ret;
    uint32_t words;
    struct AsymCrypt_ECPrimeCurveP *cp;

    if (!ti_pka_ecp_supported(grp)) {
        return TI_PKA_NOT_APPLICABLE;
    }
    words = ti_pka_mpi_words(&grp->P);
    if (Q->X.p == NULL || Q->Y.p == NULL || Q->Z.p == NULL || mbedtls_mpi_cmp_int(&Q->Z, 1) != 0 || Q->X.s < 0 || Q->Y.s < 0 ||
        mbedtls_mpi_cmp_mpi(&Q->X, &grp->P) >= 0 || mbedtls_mpi_cmp_mpi(&Q->Y, &grp->P) >= 0 ||
        mbedtls_mpi_cmp_int(e, 0) <= 0 || mbedtls_mpi_cmp_mpi(e, &grp->N) >= 0) {
        /* e = 0 (hash value 0 mod n): u1 = 0 and the engine rejects the signature as invalid, so software decides */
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
    ti_pka_mpi_to_bn(s_pub.x, words, &Q->X);
    ti_pka_mpi_to_bn(s_pub.y, words, &Q->Y);
    ti_pka_mpi_to_bn(s_sig.r, words, r);
    ti_pka_mpi_to_bn(s_sig.s, words, s);
    ti_pka_mpi_to_bn(s_h, words, e);
    ret = AsymCrypt_ECDSAVerify(ti_pka_handle, cp, &s_pub, &s_sig, s_h, CURVE_ID_NONE) == ASYM_CRYPT_RETURN_SUCCESS ?
          0 : MBEDTLS_ERR_ECP_VERIFY_FAILED;
out:
    /* public data only: nothing secret to wipe */
    ti_pka_unlock();
    return ret;
}

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */
