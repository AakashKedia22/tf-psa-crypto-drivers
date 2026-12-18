/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver, hash entry points: MD5, SHA-1, SHA-224/256 and SHA-384/512 on the DTHE SHA engine (whole blocks on the hardware, the
 * message padding in software).  One-shot and multi-step; the multi-step contexts hold the engine's register image of the digest
 * (its bytes are the digest byte stream), so contexts can be cloned and interleaved freely.  An algorithm whose switch is off, or any
 * other algorithm (SHA-512/224, SHA-512/256, SHA-3), answers PSA_ERROR_NOT_SUPPORTED and the builtin software runs it.
 */
#include <string.h>
#include "psa/crypto.h"
#include "mbedtls/platform_util.h"
#include "psa_driver/ti_psa_int.h"
#include "psa_driver/ti_psa_dthe.h"

#if TI_PSA_DRV_MD5 || TI_PSA_DRV_SHA1 || TI_PSA_DRV_SHA256 || TI_PSA_DRV_SHA512

static inline uint32_t bswap32(uint32_t v) { return __builtin_bswap32(v); }

/* algorithm -> engine id, block and digest size; 0 = not served */
static int alg_info(psa_algorithm_t alg, int *id, size_t *bs, size_t *dl)
{
    switch (alg) {
#if TI_PSA_DRV_MD5
        case PSA_ALG_MD5:     *id = TI_DTHE_SHA_MD5;    *bs = 64;  *dl = 16; return 1;
#endif
#if TI_PSA_DRV_SHA1
        case PSA_ALG_SHA_1:   *id = TI_DTHE_SHA_SHA1;   *bs = 64;  *dl = 20; return 1;
#endif
#if TI_PSA_DRV_SHA256
        case PSA_ALG_SHA_224: *id = TI_DTHE_SHA_SHA224; *bs = 64;  *dl = 28; return 1;
        case PSA_ALG_SHA_256: *id = TI_DTHE_SHA_SHA256; *bs = 64;  *dl = 32; return 1;
#endif
#if TI_PSA_DRV_SHA512
        case PSA_ALG_SHA_384: *id = TI_DTHE_SHA_SHA384; *bs = 128; *dl = 48; return 1;
        case PSA_ALG_SHA_512: *id = TI_DTHE_SHA_SHA512; *bs = 128; *dl = 64; return 1;
#endif
        default: return 0;
    }
}

static void iv_init(int id, uint32_t st[16])
{
    static const uint32_t md5[4] = { 0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U };
    static const uint32_t sha1[5] = { 0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U };
    static const uint32_t s224[8] = { 0xc1059ed8U, 0x367cd507U, 0x3070dd17U, 0xf70e5939U, 0xffc00b31U, 0x68581511U, 0x64f98fa7U, 0xbefa4fa4U };
    static const uint32_t s256[8] = { 0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U };
    /* 64 bit IVs as (hi, lo) word pairs */
    static const uint32_t s384[16] = { 0xcbbb9d5dU, 0xc1059ed8U, 0x629a292aU, 0x367cd507U, 0x9159015aU, 0x3070dd17U, 0x152fecd8U, 0xf70e5939U,
                                       0x67332667U, 0xffc00b31U, 0x8eb44a87U, 0x68581511U, 0xdb0c2e0dU, 0x64f98fa7U, 0x47b5481dU, 0xbefa4fa4U };
    static const uint32_t s512[16] = { 0x6a09e667U, 0xf3bcc908U, 0xbb67ae85U, 0x84caa73bU, 0x3c6ef372U, 0xfe94f82bU, 0xa54ff53aU, 0x5f1d36f1U,
                                       0x510e527fU, 0xade682d1U, 0x9b05688cU, 0x2b3e6c1fU, 0x1f83d9abU, 0xfb41bd6bU, 0x5be0cd19U, 0x137e2179U };
    unsigned i, n = 0;
    const uint32_t *src = NULL;
    int swap = 1;
    switch (id) {
        case TI_DTHE_SHA_MD5:    src = md5;  n = 4;  swap = 0; break;
        case TI_DTHE_SHA_SHA1:   src = sha1; n = 5;  break;
        case TI_DTHE_SHA_SHA224: src = s224; n = 8;  break;
        case TI_DTHE_SHA_SHA256: src = s256; n = 8;  break;
        case TI_DTHE_SHA_SHA384: src = s384; n = 16; break;
        default:                 src = s512; n = 16; break;
    }
    for (i = 0; i < n; i++) { st[i] = swap ? bswap32(src[i]) : src[i]; }
}

/* process the final block(s): buf holds `rem` bytes of the last partial block, total is the whole message length in bytes */
static int finalize(int id, size_t bs, uint32_t st[16], const uint8_t *rem_data, size_t rem, uint64_t total)
{
    uint8_t blk[256];
    size_t lenfield = (bs == 128) ? 16 : 8, pad_to = bs - lenfield, nblk;
    uint64_t bits = total * 8U;
    memset(blk, 0, sizeof(blk));
    memcpy(blk, rem_data, rem);
    blk[rem] = 0x80;
    nblk = (rem + 1 > pad_to) ? 2 : 1;
    for (int i = 0; i < 8; i++) {
        if (id == TI_DTHE_SHA_MD5) {
            blk[nblk * bs - lenfield + i] = (uint8_t) (bits >> (8 * i));            /* little endian */
        } else {
            blk[nblk * bs - 1 - i] = (uint8_t) (bits >> (8 * i));                    /* big endian (upper 64 bits of SHA-512's field are 0) */
        }
    }
    {
        int rc = ti_dthe_sha_blocks(id, st, blk, nblk);
        mbedtls_platform_zeroize(blk, sizeof(blk));
        return rc;
    }
}
#endif

psa_status_t ti_psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length, uint8_t *hash, size_t hash_size,
                                 size_t *hash_length)
{
    TI_PSA_STAT_CALL(HASH_COMPUTE);
#if TI_PSA_DRV_MD5 || TI_PSA_DRV_SHA1 || TI_PSA_DRV_SHA256 || TI_PSA_DRV_SHA512
    int id;
    size_t bs, dl, nb;
    uint32_t st[16];
    if (!alg_info(alg, &id, &bs, &dl) || hash_size < dl) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    iv_init(id, st);
    nb = input_length / bs;
    if (ti_dthe_sha_blocks(id, st, input, nb) != 0 ||
        finalize(id, bs, st, input + nb * bs, input_length - nb * bs, input_length) != 0) {
        mbedtls_platform_zeroize(st, sizeof(st));
        TI_PSA_RET(HASH_COMPUTE, PSA_ERROR_HARDWARE_FAILURE);
    }
    memcpy(hash, st, dl);
    *hash_length = dl;
    mbedtls_platform_zeroize(st, sizeof(st));
    TI_PSA_RET(HASH_COMPUTE, PSA_SUCCESS);
#else
    (void) alg; (void) input; (void) input_length; (void) hash; (void) hash_size; (void) hash_length;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_hash_setup(ti_psa_hash_operation_t *operation, psa_algorithm_t alg)
{
    TI_PSA_STAT_CALL(HASH_SETUP);
#if TI_PSA_DRV_MD5 || TI_PSA_DRV_SHA1 || TI_PSA_DRV_SHA256 || TI_PSA_DRV_SHA512
    int id;
    size_t bs, dl;
    if (!alg_info(alg, &id, &bs, &dl)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    memset(operation, 0, sizeof(*operation));
    operation->hw = 1;
    operation->alg = (uint8_t) id;
    iv_init(id, operation->state);
    TI_PSA_RET(HASH_SETUP, PSA_SUCCESS);
#else
    (void) operation; (void) alg;
    return PSA_ERROR_NOT_SUPPORTED;
#endif
}

psa_status_t ti_psa_hash_clone(const ti_psa_hash_operation_t *source_operation, ti_psa_hash_operation_t *target_operation)
{
    TI_PSA_STAT_CALL(HASH_CLONE);
    *target_operation = *source_operation;
    TI_PSA_STAT_HW(HASH_CLONE);
    return PSA_SUCCESS;
}

psa_status_t ti_psa_hash_update(ti_psa_hash_operation_t *operation, const uint8_t *input, size_t input_length)
{
    TI_PSA_STAT_CALL(HASH_UPDATE);
#if TI_PSA_DRV_MD5 || TI_PSA_DRV_SHA1 || TI_PSA_DRV_SHA256 || TI_PSA_DRV_SHA512
    const int id = operation->alg;
    const size_t bs = (id == TI_DTHE_SHA_SHA384 || id == TI_DTHE_SHA_SHA512) ? 128 : 64;
    size_t nb;
    operation->total += input_length;
    if (operation->buf_len != 0) {
        size_t take = bs - operation->buf_len;
        if (take > input_length) { take = input_length; }
        memcpy(operation->buf + operation->buf_len, input, take);
        operation->buf_len = (uint8_t) (operation->buf_len + take);
        input += take; input_length -= take;
        if (operation->buf_len < bs) {
            TI_PSA_RET(HASH_UPDATE, PSA_SUCCESS);
        }
        if (ti_dthe_sha_blocks(id, operation->state, operation->buf, 1) != 0) {
            TI_PSA_RET(HASH_UPDATE, PSA_ERROR_HARDWARE_FAILURE);
        }
        operation->buf_len = 0;
    }
    nb = input_length / bs;
    if (nb != 0) {
        if (ti_dthe_sha_blocks(id, operation->state, input, nb) != 0) {
            TI_PSA_RET(HASH_UPDATE, PSA_ERROR_HARDWARE_FAILURE);
        }
        input += nb * bs; input_length -= nb * bs;
    }
    memcpy(operation->buf, input, input_length);
    operation->buf_len = (uint8_t) input_length;
    TI_PSA_RET(HASH_UPDATE, PSA_SUCCESS);
#else
    (void) operation; (void) input; (void) input_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_hash_finish(ti_psa_hash_operation_t *operation, uint8_t *hash, size_t hash_size, size_t *hash_length)
{
    TI_PSA_STAT_CALL(HASH_FINISH);
#if TI_PSA_DRV_MD5 || TI_PSA_DRV_SHA1 || TI_PSA_DRV_SHA256 || TI_PSA_DRV_SHA512
    const int id = operation->alg;
    const size_t bs = (id == TI_DTHE_SHA_SHA384 || id == TI_DTHE_SHA_SHA512) ? 128 : 64;
    const size_t dl = (id == TI_DTHE_SHA_MD5) ? 16 : (id == TI_DTHE_SHA_SHA1) ? 20 : (id == TI_DTHE_SHA_SHA224) ? 28 :
                      (id == TI_DTHE_SHA_SHA256) ? 32 : (id == TI_DTHE_SHA_SHA384) ? 48 : 64;
    if (hash_size < dl) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (finalize(id, bs, operation->state, operation->buf, operation->buf_len, operation->total) != 0) {
        TI_PSA_RET(HASH_FINISH, PSA_ERROR_HARDWARE_FAILURE);
    }
    memcpy(hash, operation->state, dl);
    *hash_length = dl;
    TI_PSA_RET(HASH_FINISH, PSA_SUCCESS);
#else
    (void) operation; (void) hash; (void) hash_size; (void) hash_length;
    return PSA_ERROR_BAD_STATE;
#endif
}

psa_status_t ti_psa_hash_abort(ti_psa_hash_operation_t *operation)
{
    TI_PSA_STAT_CALL(HASH_ABORT);
    mbedtls_platform_zeroize(operation, sizeof(*operation));
    TI_PSA_STAT_HW(HASH_ABORT);
    return PSA_SUCCESS;
}
