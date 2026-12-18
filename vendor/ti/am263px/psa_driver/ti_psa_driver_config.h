/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: per-feature switches.
 *
 * TI_PSA_DRIVER (the master switch, defined by the build, see CMakeLists.txt) puts the ti_psa_* entry points ahead of the builtin
 * software in the PSA dispatch (hooks: TF-M lib/ext/tf-psa-crypto patch 0020 of platform ti/am263px_hsm).  Each feature below
 * selects whether the entry points of that family try the hardware engine (1) or answer PSA_ERROR_NOT_SUPPORTED so that the
 * builtin software runs (0).  Override with -DTI_PSA_DRV_<X>=1.
 *
 * The driver serves transparent keys (location 0) only.  MBEDTLS_PSA_ACCEL_* is never defined: the builtin software stays the
 * fallback for everything the hardware refuses.
 */
#ifndef TI_PSA_DRIVER_CONFIG_H
#define TI_PSA_DRIVER_CONFIG_H

/* Master switch off (TI_PSA_DRIVER undefined): every feature is 0, a -DTI_PSA_DRV_<X>=1 is a redefinition error. */
#if !defined(TI_PSA_DRIVER)
#define TI_PSA_DRV_TRNG       0
#define TI_PSA_DRV_AES        0
#define TI_PSA_DRV_GCM        0
#define TI_PSA_DRV_CCM        0
#define TI_PSA_DRV_CMAC       0
#define TI_PSA_DRV_CMAC_MULTI 0
#define TI_PSA_DRV_CCM_MULTI  0
#define TI_PSA_DRV_GCM_MULTI  0
#define TI_PSA_DRV_MD5        0
#define TI_PSA_DRV_SHA1       0
#define TI_PSA_DRV_SHA256     0
#define TI_PSA_DRV_SHA512     0
#define TI_PSA_DRV_RSA        0
#define TI_PSA_DRV_ECDSA      0
#define TI_PSA_DRV_ECDH       0
#define TI_PSA_DRV_ECDH_MONT  0
#define TI_PSA_DRV_KEYGEN     0
#endif

/* PKA and TRNG on the AM263Px HSM Cortex-M4.  On the R5F these engines are only reachable in a special device mode (the R5F port gated
 * them behind TI_PSA_HAVE_R5F_PKA_RNG); on the HSM core they are owned by the core that runs this driver, so the gate is always open
 * and the security_common PKA / RNG sources are built in their HSM-native variant (SOC_AM263PX without __ARM_ARCH_7R__). */
#ifndef TI_PSA_HAVE_R5F_PKA_RNG
#define TI_PSA_HAVE_R5F_PKA_RNG 1
#endif
#define TI_PSA_PKA_RNG_DEFAULT 1

/* TRNG: the platform entropy source (mbedtls_psa_external_get_random in ti_psa_entropy.c) reads the TRNG, raw engine output after the
 * continuous health tests of trng_hw.c.  0: no hardware entropy source is built; the platform must provide another (NV seed). */
#ifndef TI_PSA_DRV_TRNG
#define TI_PSA_DRV_TRNG       TI_PSA_PKA_RNG_DEFAULT
#endif

/* DTHE engine */
#ifndef TI_PSA_DRV_AES
#define TI_PSA_DRV_AES        1   /* AES-ECB / CBC / CTR */
#endif
#ifndef TI_PSA_DRV_GCM
#define TI_PSA_DRV_GCM        1   /* AES-GCM AEAD */
#endif
#ifndef TI_PSA_DRV_CCM
#define TI_PSA_DRV_CCM        1   /* AES-CCM AEAD */
#endif
#ifndef TI_PSA_DRV_CMAC
#define TI_PSA_DRV_CMAC       1   /* AES-CMAC */
#endif
/* Multi-step (streaming) AEAD / MAC: the operation context holds the whole state (chaining value, counter, GHASH accumulator, partial
 * block, software key schedule), so operations may interleave with each other and with one-shot calls.  Hardware or software of the
 * operation is decided at setup and the builtin never takes over; inside the operation every update is routed on its own (see
 * TI_PSA_MULTI_HW_MIN).  CMAC_MULTI: CBC-MAC chaining; CCM_MULTI: CBC-MAC and CTR; GCM_MULTI: AES-CTR (GHASH in software: the DTHE cannot
 * restore an intermediate GHASH value).  Independent of the one-shot switches above. */
/* TI_PSA_MULTI_HW_MIN: every update of a multi-step GCM / CCM / CMAC operation is routed on its own: pieces of at least this many bytes run on the
 * DTHE, shorter ones on the software AES (same key, same state in the context, identical result).  Measured crossover: see results/v4/SUMMARY.md. */
#ifndef TI_PSA_MULTI_HW_MIN
#define TI_PSA_MULTI_HW_MIN   256U
#endif
#ifndef TI_PSA_DRV_CMAC_MULTI
#define TI_PSA_DRV_CMAC_MULTI 1
#endif
#ifndef TI_PSA_DRV_CCM_MULTI
#define TI_PSA_DRV_CCM_MULTI  1
#endif
#ifndef TI_PSA_DRV_GCM_MULTI
#define TI_PSA_DRV_GCM_MULTI  1
#endif
#ifndef TI_PSA_DRV_MD5
#define TI_PSA_DRV_MD5        0   /* works (tested), but no faster than the software: 0.92-0.96 of it at 1-8 KiB */
#endif
#ifndef TI_PSA_DRV_SHA1
#define TI_PSA_DRV_SHA1       1
#endif
#ifndef TI_PSA_DRV_SHA256
#define TI_PSA_DRV_SHA256     1   /* SHA-224 and SHA-256 */
#endif
#ifndef TI_PSA_DRV_SHA512
#define TI_PSA_DRV_SHA512     1   /* SHA-384 and SHA-512 */
#endif
/* PKA engine */
#ifndef TI_PSA_DRV_RSA
#define TI_PSA_DRV_RSA        0   /* RSA sign / verify / encrypt / decrypt: compiled, default OFF as on the R5F (see README, intermittent
                                   * hang observed on the R5F, later attributed to the OCRAM last-line SoC issue, not re-verified) */
#endif
#ifndef TI_PSA_DRV_ECDSA
#define TI_PSA_DRV_ECDSA      TI_PSA_PKA_RNG_DEFAULT
#endif
#ifndef TI_PSA_DRV_ECDH
#define TI_PSA_DRV_ECDH       TI_PSA_PKA_RNG_DEFAULT   /* ECDH on the Weierstrass curves */
#endif
#ifndef TI_PSA_DRV_ECDH_MONT
#define TI_PSA_DRV_ECDH_MONT  TI_PSA_PKA_RNG_DEFAULT   /* X25519 / X448 */
#endif
#ifndef TI_PSA_DRV_KEYGEN
#define TI_PSA_DRV_KEYGEN     TI_PSA_PKA_RNG_DEFAULT   /* ECC generate_key / export_public_key */
#endif

#endif /* TI_PSA_DRIVER_CONFIG_H */
