# TI AM13E23x — PSA Crypto driver (AES only)

PSA Crypto driver for the Texas Instruments **AM13E23x** (Cortex-M33)
family, implementing a hardware driver for **AES only** on top of the TI
MCU+ SDK driverlib (`DL_AES_*`).

## Why AES only

The AM13E23x has a dedicated AES/DTHE block but no public-key or hashing
accelerator. Anything else (SHA, ECDSA, RSA, PQC) must stay in software.
Advertising an AES driver while the rest is software is therefore the
honest split, and it lets PSA route exactly the AES operations to hardware.

## Hardware mapping

| PSACrypto | Hardware |
|---|---|
| `PSA_KEY_TYPE_AES` (128/192/256) | AES key registers via `DL_AES_setKey` |
| `PSA_ALG_ECB_NO_PADDING` | `DL_AES_initECB` |
| `PSA_ALG_CBC_NO_PADDING` | `DL_AES_initCBC` |
| `PSA_ALG_CTR` | `DL_AES_initCTR` |
| `PSA_ALG_GCM` | `DL_AES_initGCM` + `DL_AES_setGCMHashKey` |
| `PSA_ALG_CCM` | `DL_AES_initCCM` + `DL_AES_loadCCMNonceAndCounter` |
| `PSA_ALG_CMAC` | `DL_AES_initCMAC` |

The block engine is word-oriented: data goes in 128-bit blocks via
`DL_AES_loadInputData`, and the driver polls `DL_AES_isOutputReady`
before `DL_AES_readOutputData`. There is no interrupt requirement.

## Layout

```
vendor/ti/am13e23x/
    common/                 shared error codes
    low_level_driver/       DL_AES wrapper, no PSA dependency
        include/
        src/
    psa_driver_api/         PSA entry points calling the low level driver
```

The low-level driver deliberately does **not** include PSA headers. It
returns `am13e23x_err_t`, which `psa_driver_api/` maps to `psa_status_t`.
This keeps the register-level code usable from non-PSA contexts (tests,
bare-metal bring-up) and matches how `vendor/arm/cc3xx` is layered.

## Platform interface

The driver does not assume how clocks or resets are managed. The
integrating image supplies `am13e23x_platform.h` hooks:

- `am13e23x_platform_aes_enable()` — power/clock the AES block
- `am13e23x_platform_aes_disable()` — optional, for low-power builds

The SDK build already does this through SysConfig; the hooks exist so the
driver compiles in repositories that use a different startup path.

## Scope of this initial implementation

Implemented now:

- Key load for 128/192/256-bit keys
- ECB, CBC, CTR encrypt and decrypt (16-byte block granularity)
- GCM encrypt/decrypt, including derivation of the GHASH subkey by
  AES-ECB encrypting a zero block, which the hardware requires before
  `DL_AES_setGCMHashKey`

Explicitly not implemented yet:

- CCM (register sequence understood, not wired)
- CMAC / CBC-MAC
- Multi-part (`setup` / `update` / `finish`) cipher state; single-part
  only for now
- Any non-AES primitive

## Known constraints

- **Block granularity.** The AES engine processes 16 bytes per load. CTR is
  a stream mode at the PSA level, but this driver currently requires input
  lengths that are multiples of 16 and does not carry a partial block
  between calls. Callers needing arbitrary lengths must buffer.
- **Alignment.** `DL_AES_*` returns `DL_AES_STATUS_UNALIGNED_ACCESS` for
  unaligned buffers. The driver copies through a word-aligned bounce buffer
  when the caller's pointer is not 32-bit aligned.
- **No DMA.** Data is moved by the core. For the buffer sizes SPDM uses
  this is fine; a DMA path would be the next optimisation.
