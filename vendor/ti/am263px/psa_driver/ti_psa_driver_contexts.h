/*
 * Copyright (C) 2026 Texas Instruments Incorporated
 *
 * TI PSA driver: operation contexts of the multi-step operations (members of the psa_driver_*_context_t unions).
 *
 * Self contained (stdint only): this header is read from psa/crypto_driver_contexts_*.h, before any other PSA type exists.
 */
#ifndef TI_PSA_DRIVER_CONTEXTS_H
#define TI_PSA_DRIVER_CONTEXTS_H

#include <stdint.h>

/* words of the software AES key schedule kept in the multi-step contexts (a mbedtls_aes_context, checked in the .c files) */
#define TI_PSA_SWKS_WORDS  72
#define TI_PSA_MAC_CMAC   1
#define TI_PSA_MAC_HMAC   2
#define TI_PSA_AEAD_GCM   1
#define TI_PSA_AEAD_CCM   2

/* `hw` is decided at setup: 1 = the engine runs the operation, 0 is never stored (the builtin software gets it then). */

typedef struct {
    uint8_t  hw;
    uint8_t  alg;        /* ti_psa hash algorithm id (TI_PSA_HASH_*) */
    uint8_t  buf_len;    /* bytes pending in buf */
    uint8_t  reserved;
    uint32_t state[16];  /* running digest (up to SHA-512) */
    uint64_t total;      /* bytes hashed so far */
    uint8_t  buf[128];   /* partial block */
} ti_psa_hash_operation_t;

typedef struct {
    uint8_t  hw;
    uint8_t  mode;       /* TI_PSA_CIPHER_ECB / CBC / CTR */
    uint8_t  encrypt;
    uint8_t  key_len;
    uint8_t  iv_len;
    uint8_t  iv_set;
    uint8_t  buf_len;
    uint8_t  padding;    /* PKCS#7 */
    uint8_t  key[32];
    uint8_t  iv[16];     /* chaining value / counter block */
    uint8_t  buf[16];    /* partial block */
} ti_psa_cipher_operation_t;

/* Multi-step CMAC (HMAC is not handled by this driver).  state = CBC chaining value, buf / buf_len = the last 1..16 bytes (held back for finish),
 * swks = software AES key schedule (updates shorter than TI_PSA_MULTI_HW_MIN run on it, longer ones on the engine). */
typedef struct {
    uint8_t  hw;
    uint8_t  alg;        /* TI_PSA_MAC_CMAC */
    uint8_t  verify;
    uint8_t  key_len;
    uint8_t  buf_len;
    uint8_t  mac_len;
    uint8_t  reserved[2];
    uint8_t  key[32];
    uint8_t  state[16];
    uint8_t  buf[16];
    uint32_t swks[TI_PSA_SWKS_WORDS];
} ti_psa_mac_operation_t;

/* Multi-step AEAD.  The whole state lives here: nothing is kept on the engine between two PSA calls.
 * CCM: mac = CBC-MAC chaining value, u.ccm.buf / buf_len = the partial block of the CBC-MAC stream (AD with its 2 byte length prefix, then the
 *      message), ctr = counter block A_i of the next keystream block, ks[ks_pos..16) = unused keystream, swks = software AES key schedule, u.ccm.nonce / nonce_len, ad_len /
 *      msg_len = the lengths of set_lengths, ad_done / msg_done = bytes consumed.
 * GCM: mac = GHASH accumulator (the bytes of a partial block are already XORed in; ad_done / msg_done % 16 give the offset), u.gcm.base = E(J0),
 *      ctr = the next counter block (inc32), ks as above, ad_done / msg_done = the lengths so far, u.gcm.hh / hl = the 4 bit GHASH table. */
typedef struct {
    uint8_t  hw;
    uint8_t  mode;       /* TI_PSA_AEAD_GCM / CCM */
    uint8_t  encrypt;
    uint8_t  key_len;
    uint8_t  nonce_len;
    uint8_t  tag_len;
    uint8_t  flags;      /* TI_PSA_AF_* */
    uint8_t  buf_len;
    uint8_t  ks_pos;     /* unused keystream: ks[ks_pos .. 16), 16 = none */
    uint8_t  reserved[7];
    uint8_t  key[32];
    uint8_t  ctr[16];    /* counter block of the next keystream block */
    uint8_t  ks[16];
    uint8_t  mac[16];
    uint64_t ad_len;
    uint64_t msg_len;
    uint64_t ad_done;
    uint64_t msg_done;
    uint32_t swks[TI_PSA_SWKS_WORDS];   /* software AES key schedule */
    union {                  /* the modes use different members (keeps the context within the builtin one) */
        struct { uint8_t base[16]; uint64_t hh[16]; uint64_t hl[16]; } gcm;
        struct { uint8_t nonce[16]; uint8_t buf[16]; } ccm;
    } u;
} ti_psa_aead_operation_t;

#define TI_PSA_AF_NONCE    0x01U   /* set_nonce done */
#define TI_PSA_AF_LENGTHS  0x02U   /* set_lengths done */
#define TI_PSA_AF_START    0x04U   /* CCM: B0 absorbed (nonce and lengths both known) */

#endif /* TI_PSA_DRIVER_CONTEXTS_H */
