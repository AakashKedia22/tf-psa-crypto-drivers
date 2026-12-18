/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: PKA (EIP-29T2) engine layer.  Operands are Mbed TLS bignums (the private bignum / ecp API of the builtin driver, used
 * only inside the driver); the engine code is the one of the 3.6.8 port (engines_3_6/pka_hw.c, rsa_pka.c, ecp_pka.c, ecdsa_pka.c,
 * ecdh_pka.c) with the 4.x header names.
 *
 * Return codes of the engine functions: 0 = done, TI_PKA_NOT_APPLICABLE (1) = the PKA cannot do this operand set (nothing was
 * computed: the caller leaves the request to the builtin software), negative = hardware failure or Mbed TLS error.
 */
#ifndef TI_PSA_PKA_H
#define TI_PSA_PKA_H

#include "psa_driver/ti_psa_driver_config.h"

/* everything below needs the PKA / TRNG access from the R5F, see TI_PSA_HAVE_R5F_PKA_RNG in ti_psa_driver_config.h */
#if TI_PSA_HAVE_R5F_PKA_RNG

#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif
#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include <stdint.h>
#include "psa/crypto.h"
#include "mbedtls/private/bignum.h"
#include "mbedtls/private/ecp.h"
#include <security_common/drivers/crypto/asym_crypt.h>

#define TI_PKA_NOT_APPLICABLE 1
#define TI_PKA_HW_ERR         (-1)

extern AsymCrypt_Handle ti_pka_handle;

int ti_pka_lock(void);
void ti_pka_unlock(void);
/* lock held: open the engine on first use (takes the TRNG lock for the duration: AsymCrypt_open() runs RNG_setup()) */
int ti_pka_open_locked(void);
/* lock held: zero the first `words` words of PKA RAM */
void ti_pka_wipe_ram(uint32_t words);

/* mbedtls_mpi <-> SDK bigint (size word + little-endian words, zero padded to `words`) */
void ti_pka_mpi_to_bn(uint32_t *bn, uint32_t words, const mbedtls_mpi *X);
int ti_pka_bn_to_mpi(mbedtls_mpi *X, const uint32_t *bn, uint32_t words);
uint32_t ti_pka_mpi_words(const mbedtls_mpi *X);

/* ---- RSA (ti_psa_pka_rsa.c) ---- */
/* R = A^E mod N: N odd, 128..4128 bits, E of 1..64 bits, 0 < A < N */
int ti_pka_rsa_public(mbedtls_mpi *R, const mbedtls_mpi *A, const mbedtls_mpi *E, const mbedtls_mpi *N);
/* R = A^d mod P*Q from the CRT key (DP = d mod P-1, DQ = d mod Q-1, QP = Q^-1 mod P): P, Q distinct odd, 2..64 words, 0 < A < P*Q */
int ti_pka_rsa_crt(mbedtls_mpi *R, const mbedtls_mpi *A, const mbedtls_mpi *P, const mbedtls_mpi *Q, const mbedtls_mpi *DP,
                   const mbedtls_mpi *DQ, const mbedtls_mpi *QP);

/* ---- elliptic curves (ti_psa_pka_ecp.c, ti_psa_pka_ecdh.c) ---- */
/* 1 when the engine does this group (prime curves of up to 17 words) */
int ti_pka_ecp_supported(const mbedtls_ecp_group *grp);
/* PKA lock held: curve parameters of grp as SDK bigints in a shared buffer valid until unlock; NULL on failure */
struct AsymCrypt_ECPrimeCurveP *ti_pka_load_curve(const mbedtls_ecp_group *grp, uint32_t words);
/* ECDSA: the nonce k is always supplied (the engine must never draw one from the TRNG) */
int ti_pka_ecdsa_sign(const mbedtls_ecp_group *grp, mbedtls_mpi *r, mbedtls_mpi *s, const mbedtls_mpi *d, const mbedtls_mpi *k,
                      const mbedtls_mpi *e);
int ti_pka_ecdsa_verify(const mbedtls_ecp_group *grp, const mbedtls_ecp_point *Q, const mbedtls_mpi *r, const mbedtls_mpi *s,
                        const mbedtls_mpi *e);
/* R = k * P (affine P, 1 < k < n) */
int ti_pka_ecp_mul(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R, const mbedtls_mpi *k, const mbedtls_ecp_point *P);
/* X25519 / X448 ladder: Xout = x(k * (X, .)) */
int ti_pka_ecp_mont(const mbedtls_ecp_group *grp, mbedtls_mpi *Xout, const mbedtls_mpi *k, const mbedtls_mpi *X);

#endif /* TI_PSA_HAVE_R5F_PKA_RNG */

#endif /* TI_PSA_PKA_H */
