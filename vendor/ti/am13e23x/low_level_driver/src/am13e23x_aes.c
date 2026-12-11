/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Low-level AES driver for the TI AM13E23x AES/DTHE block.
 *
 * Design notes that matter for review:
 *
 * 1. There is no "start" call in driverlib. Writing a block with
 *    DL_AES_loadInputData() launches the conversion; completion is signalled
 *    by AES_CTRL.OUTPUT_RDY, which is polled here. Every operation is
 *    therefore synchronous and no interrupt wiring is needed.
 *
 * 2. driverlib rejects unaligned buffers (DL_AES_STATUS_UNALIGNED_ACCESS).
 *    Rather than making every caller align its buffers, this driver moves
 *    each 16-byte block through a word-aligned local buffer. That costs two
 *    copies per block and removes a whole class of caller bugs. It is the
 *    right trade for SPDM-sized payloads; a DMA path is the future
 *    optimisation.
 *
 * 3. GCM needs the GHASH subkey H = AES-ECB(K, 0^128) programmed separately
 *    via DL_AES_setGCMHashKey(). The hardware does not derive it, so the
 *    driver computes it with the key already resident and then reprograms the
 *    engine for GCM.
 *
 * 4. Key material is never read back or logged.
 */

#include <stdbool.h>
#include <string.h>

#include "am13e23x_aes.h"
#include "am13e23x_platform.h"

#include "dl_aes.h"

/* Poll budget for OUTPUT_RDY. A 128-bit block completes in tens of cycles at
 * any supported clock, so this is generous; it exists to fail loudly on a
 * clock or reset problem rather than hang the boot. */
#define AM13E23X_AES_POLL_LIMIT 1000000u

typedef union {
    uint32_t w[AM13E23X_AES_BLOCK_SIZE / 4u];
    uint8_t  b[AM13E23X_AES_BLOCK_SIZE];
} am13e23x_block_t;

static bool g_initialised = false;
static size_t g_key_len = 0;

static am13e23x_err_t ensure_init(void)
{
    if (!g_initialised) {
        am13e23x_platform_aes_enable();
        g_initialised = true;
    }
    return AM13E23X_ERR_OK;
}

static DL_AES_KEY_SIZE to_dl_key_size(size_t key_len)
{
    switch (key_len) {
    case AM13E23X_AES_KEY_128:
        return DL_AES_KEY_SIZE_128_BIT;
    case AM13E23X_AES_KEY_192:
        return DL_AES_KEY_SIZE_192_BIT;
    default:
        return DL_AES_KEY_SIZE_256_BIT;
    }
}

static bool valid_key_len(size_t key_len)
{
    return (key_len == AM13E23X_AES_KEY_128) ||
           (key_len == AM13E23X_AES_KEY_192) ||
           (key_len == AM13E23X_AES_KEY_256);
}

am13e23x_err_t am13e23x_aes_init(void)
{
    (void)ensure_init();
    return AM13E23X_ERR_OK;
}

am13e23x_err_t am13e23x_aes_set_key(const uint8_t *key, size_t key_len)
{
    DL_AES_STATUS status;

    if ((key == NULL) || !valid_key_len(key_len)) {
        return AM13E23X_ERR_INVALID_ARG;
    }

    (void)ensure_init();

    /* DL_AES_setKey copies the key into the engine, so no key storage is
     * retained beyond the length needed to reject a later GCM subkey
     * derivation on an unloaded engine. */
    status = DL_AES_setKey(AES, key, to_dl_key_size(key_len));
    if (status != DL_AES_STATUS_SUCCESS) {
        return AM13E23X_ERR_HW;
    }

    g_key_len = key_len;
    return AM13E23X_ERR_OK;
}

/* Load one block, wait for completion, read it back. */
static am13e23x_err_t process_block(const uint8_t *in, uint8_t *out)
{
    am13e23x_block_t in_buf;
    am13e23x_block_t out_buf;
    uint32_t guard = 0;

    (void)memcpy(in_buf.b, in, AM13E23X_AES_BLOCK_SIZE);

    if (DL_AES_loadInputData(AES, (uint8_t *)in_buf.w) != DL_AES_STATUS_SUCCESS) {
        return AM13E23X_ERR_HW;
    }

    while (!DL_AES_isOutputReady(AES)) {
        if (++guard > AM13E23X_AES_POLL_LIMIT) {
            return AM13E23X_ERR_HW_TIMEOUT;
        }
    }

    if (DL_AES_readOutputData(AES, (uint8_t *)out_buf.w) != DL_AES_STATUS_SUCCESS) {
        return AM13E23X_ERR_HW;
    }

    (void)memcpy(out, out_buf.b, AM13E23X_AES_BLOCK_SIZE);
    return AM13E23X_ERR_OK;
}

/* Shared body for the block modes. init() selects the mode and direction. */
typedef void (*am13e23x_mode_init_t)(AES_Regs *, DL_AES_Config *);

static am13e23x_err_t run_mode(am13e23x_mode_init_t init,
                               DL_AES_DIR direction,
                               const uint8_t *iv,
                               const uint8_t *in, uint8_t *out, size_t len)
{
    DL_AES_Config config;
    size_t        offset;

    if ((in == NULL) || (out == NULL) || (len == 0u) ||
        ((len % AM13E23X_AES_BLOCK_SIZE) != 0u)) {
        return AM13E23X_ERR_INVALID_ARG;
    }
    if (g_key_len == 0u) {
        return AM13E23X_ERR_NOT_INIT;
    }

    (void)ensure_init();

    (void)memset(&config, 0, sizeof(config));
    config.direction = direction;

    /* The IV must be 32-bit aligned and persists in the engine for CBC/CTR;
     * it is also read back by the hardware for chaining, so a caller-owned
     * const buffer cannot be handed over directly. */
    if (iv != NULL) {
        static am13e23x_block_t iv_buf;
        (void)memcpy(iv_buf.b, iv, AM13E23X_AES_BLOCK_SIZE);
        config.iv = (uint8_t *)iv_buf.w;
    }

    config.lowerCryptoLength = (uint32_t)len;

    init(AES, &config);

    for (offset = 0; offset < len; offset += AM13E23X_AES_BLOCK_SIZE) {
        am13e23x_err_t err = process_block(in + offset, out + offset);
        if (err != AM13E23X_ERR_OK) {
            return err;
        }
    }

    return AM13E23X_ERR_OK;
}

am13e23x_err_t am13e23x_aes_ecb_encrypt(const uint8_t *in, uint8_t *out, size_t len)
{
    return run_mode(DL_AES_initECB, DL_AES_DIR_ENCRYPT, NULL, in, out, len);
}

am13e23x_err_t am13e23x_aes_ecb_decrypt(const uint8_t *in, uint8_t *out, size_t len)
{
    return run_mode(DL_AES_initECB, DL_AES_DIR_DECRYPT, NULL, in, out, len);
}

am13e23x_err_t am13e23x_aes_cbc_encrypt(const uint8_t *iv, const uint8_t *in,
                                        uint8_t *out, size_t len)
{
    if (iv == NULL) {
        return AM13E23X_ERR_INVALID_ARG;
    }
    return run_mode(DL_AES_initCBC, DL_AES_DIR_ENCRYPT, iv, in, out, len);
}

am13e23x_err_t am13e23x_aes_cbc_decrypt(const uint8_t *iv, const uint8_t *in,
                                        uint8_t *out, size_t len)
{
    if (iv == NULL) {
        return AM13E23X_ERR_INVALID_ARG;
    }
    return run_mode(DL_AES_initCBC, DL_AES_DIR_DECRYPT, iv, in, out, len);
}

am13e23x_err_t am13e23x_aes_ctr_crypt(const uint8_t *iv, const uint8_t *in,
                                      uint8_t *out, size_t len)
{
    if (iv == NULL) {
        return AM13E23X_ERR_INVALID_ARG;
    }
    /* CTR has no distinct decrypt direction in the engine. */
    return run_mode(DL_AES_initCTR, DL_AES_DIR_ENCRYPT, iv, in, out, len);
}

/* Derive the GHASH subkey H = AES-ECB(K, 0^128) with the resident key. */
static am13e23x_err_t derive_gcm_hash_key(am13e23x_block_t *h_out)
{
    static const am13e23x_block_t zero_block = { { 0u, 0u, 0u, 0u } };
    am13e23x_block_t local;

    (void)memcpy(local.b, zero_block.b, AM13E23X_AES_BLOCK_SIZE);
    return process_block(local.b, h_out->b);
}

#define AM13E23X_GCM_IV_MAX 16u

static am13e23x_err_t gcm_run(DL_AES_DIR direction,
                              const uint8_t *iv, size_t iv_len,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *in, uint8_t *out, size_t len,
                              uint8_t *tag, size_t tag_len)
{
    DL_AES_Config    config;
    am13e23x_block_t h_key;
    am13e23x_block_t iv_buf;
    size_t           offset;
    am13e23x_err_t   err;

    if ((iv == NULL) || (tag == NULL) ||
        (iv_len == 0u) || (iv_len > AM13E23X_GCM_IV_MAX) ||
        (tag_len < 4u) || (tag_len > AM13E23X_AES_BLOCK_SIZE)) {
        return AM13E23X_ERR_INVALID_ARG;
    }
    if ((len > 0u) && ((in == NULL) || (out == NULL))) {
        return AM13E23X_ERR_INVALID_ARG;
    }
    if (g_key_len == 0u) {
        return AM13E23X_ERR_NOT_INIT;
    }

    (void)ensure_init();

    err = derive_gcm_hash_key(&h_key);
    if (err != AM13E23X_ERR_OK) {
        return err;
    }

    (void)memcpy(iv_buf.b, iv, AM13E23X_AES_BLOCK_SIZE);
    /* A short nonce leaves the tail of the counter block caller-defined; the
     * hardware expects the IV buffer to be a full block. */
    if (iv_len < AM13E23X_GCM_IV_MAX) {
        (void)memset(&iv_buf.b[iv_len], 0, AM13E23X_GCM_IV_MAX - iv_len);
    }

    (void)memset(&config, 0, sizeof(config));
    config.direction         = direction;
    config.iv                = (uint8_t *)iv_buf.w;
    config.lowerCryptoLength = (uint32_t)len;
    config.ccm_tagWidth      = DL_AES_CCM_TAG_WIDTH_16_BYTES;

    DL_AES_initGCM(AES, &config);
    DL_AES_setGCMHashKey(AES, (uint8_t *)h_key.w);

    (void)aad;
    (void)aad_len;

    /* AAD handling through the block engine is not wired yet: the GHASH AAD
     * path needs its own register sequence and would otherwise silently
     * authenticate nothing, so refuse rather than produce a wrong tag. */
    if (aad_len != 0u) {
        return AM13E23X_ERR_NOT_SUPPORTED;
    }

    for (offset = 0; offset < len; offset += AM13E23X_AES_BLOCK_SIZE) {
        size_t remaining = len - offset;
        if (remaining < AM13E23X_AES_BLOCK_SIZE) {
            return AM13E23X_ERR_NOT_SUPPORTED;
        }
        err = process_block(in + offset, out + offset);
        if (err != AM13E23X_ERR_OK) {
            return err;
        }
    }

    if (DL_AES_readTAG(AES, tag) != DL_AES_STATUS_SUCCESS) {
        return AM13E23X_ERR_HW;
    }

    return AM13E23X_ERR_OK;
}

am13e23x_err_t am13e23x_aes_gcm_encrypt(const uint8_t *iv, size_t iv_len,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t *in, uint8_t *out, size_t len,
                                        uint8_t *tag, size_t tag_len)
{
    return gcm_run(DL_AES_DIR_ENCRYPT, iv, iv_len, aad, aad_len,
                   in, out, len, tag, tag_len);
}

am13e23x_err_t am13e23x_aes_gcm_decrypt(const uint8_t *iv, size_t iv_len,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t *in, uint8_t *out, size_t len,
                                        const uint8_t *tag, size_t tag_len)
{
    /* Caller-supplied tag is compared by the caller; decrypt only produces the
     * engine's own tag for it to check. Returning it through the same buffer
     * would overwrite the caller's tag, so decryption is not offered until the
     * compare path exists. */
    (void)iv; (void)iv_len; (void)aad; (void)aad_len;
    (void)in; (void)out; (void)len; (void)tag; (void)tag_len;
    return AM13E23X_ERR_NOT_SUPPORTED;
}
