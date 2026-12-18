# TI AM263Px (HSM Cortex-M4) PSA Crypto driver

Transparent PSA Cryptoprocessor driver for the crypto engines of the TI AM263Px HSM subsystem, to run on the HSM Cortex-M4 under
TF-M (Crypto partition of TF-PSA-Crypto):

| PSA operation | Engine | Switch (`ti_psa_driver_config.h`) | Default |
|---|---|---|---|
| random (`mbedtls_psa_external_get_random`) | TRNG (EIP-76) | `TI_PSA_DRV_TRNG` | on |
| AES-ECB / CBC / CTR | DTHE AES (EIP-120) | `TI_PSA_DRV_AES` | on |
| AES-GCM, AES-CCM (one-shot and multi-part), AES-CMAC | DTHE AES (+ software GHASH) | `TI_PSA_DRV_GCM`, `_CCM`, `_CMAC`, `_*_MULTI` | on |
| SHA-1 / 224 / 256 / 384 / 512 | DTHE SHA (EIP-57) | `TI_PSA_DRV_SHA1`, `_SHA256`, `_SHA512` | on |
| ECDSA sign / verify (NIST P-256/384/521, secp256k1, Brainpool) | PKA (EIP-29T2) | `TI_PSA_DRV_ECDSA` | on |
| ECDH, X25519 / X448, EC public key export | PKA | `TI_PSA_DRV_ECDH`, `_ECDH_MONT`, `_KEYGEN` | on |
| RSA sign / verify / encrypt / decrypt | PKA | `TI_PSA_DRV_RSA` | **off** (compiled, as on the R5F) |
| MD5 | DTHE SHA | `TI_PSA_DRV_MD5` | off (no gain over software) |

The driver serves transparent keys only (key location 0) and never advertises `MBEDTLS_PSA_ACCEL_*`: every entry point answers
`PSA_ERROR_NOT_SUPPORTED` for what the hardware does not do, and the builtin software of TF-PSA-Crypto runs instead (fallback). Known
software fallbacks of the R5F driver are kept (odd 32-bit word counts in RSA, X25519/X448 low-order points).

The driver is the HSM port of the R5F driver of the MCU+ SDK (`source/networking/mbedtls_library/mbedtls_ti/psa_driver`, branch
`mbedtls-4.1-public`, proven on the AM263Px LaunchPad).

## Layout

```
psa_driver/     ti_psa_* entry points (the driver) and its engine layer (DTHE AES / SHA, PKA glue, TRNG)
                ti_psa_hw.[ch]   platform shim: addresses, DWT cycle counter, optional engine reset release
                ti_psa_entropy.c mbedtls_psa_external_get_random() over the TRNG
low_level/      MCU+ SDK security_common sources (BSD-3, copied verbatim with their licence headers):
                  src/pka.c, src/rng.c, src/crypto_util.c and include/security_common/... headers
                Replacement headers for the SDK DPL / CSL headers the BSD sources include (include/kernel/dpl, include/drivers/hw_include)
CMakeLists.txt  INTERFACE library `ti_am263px_psa_driver`: sources + include paths + definitions for the library that links it
```

The PKA sequencer firmware (`eip29t2_firmware.[ch]`, "Texas Instruments Text File License", Inside Secure firmware) is **not** in this
repository. Set `TI_AM263PX_PKA_FW_DIR` to `<MCU+ SDK>/source/security/security_common/drivers/crypto/pka`.

## Porting notes (R5F to HSM M4)

* Compiler: GCC (arm-none-eabi). The driver uses only portable C (`__attribute__` aligned / weak removed where not needed); no TI clang
  pragmas or intrinsics were present in the engine code.
* No cache maintenance: the Cortex-M4 has no data cache, and the engines run in CPU (non-DMA) mode: the DTHE DMA path is **not used**
  (`DMA_REQ_*_EN` cleared at reset of the AES block). The HSM has an EDMA (TPCC/TPTC in HSM_CTRL), but the DTHE sample code of the
  SDK ships the RTDMA/EDMA glue for the R5F only; CPU mode is sufficient for the PoC and avoids DMA-to-HSM-RAM firewall questions.
* DPL replaced by `ti_psa_hw.c`: time base = DWT CYCCNT (poll-count fallback when the counter does not run); no HwiP / SemaphoreP:
  the driver is only called from the TF-M Crypto partition, which serves one request at a time, and never from an interrupt.
  Add locking to the engine layers (the `hw_lock` / `trng_lock` / `ti_pka_lock` stubs) before adding a second client.
* `TI_PSA_HAVE_R5F_PKA_RNG` is constant 1: PKA and TRNG are owned by the HSM core. The SDK `pka.c` / `rng.c` are built for
  `SOC_AM263PX` without `__ARM_ARCH_7R__`, i.e. their HSM-native variant (`PKA_enable`: PKA internal clocks + firmware load;
  `AsymCrypt_open`: TRNG setup; ECDSA nonce and key generation from the TRNG). The driver always supplies the ECDSA nonce itself.

## Engine addresses and what the HSM must do to enable them

| Block | Base (SoC map, `CSL_HSM_*_U_BASE` in the SDK) | Used by |
|---|---|---|
| DTHE | 0xCE000000 | clock gating regs (EIP_CGCFG/EIP_CGREQ at +0x200 / +0x204), CRC |
| SHA (EIP-57) | secure page 0xCE004000, public page 0xCE005000 | `ti_psa_dthe_sha.c` (public page by default) |
| AES (EIP-120) | secure page 0xCE006000, public page 0xCE007000 | `ti_psa_dthe_aes.c` (public page by default) |
| TRNG (EIP-76) | 0xCE00A000 | `trng_hw.c`, SDK `rng.c` |
| PKA (EIP-29T2) | 0xCE010000 (PKA RAM 0xCE014000) | SDK `pka.c` |

The addresses are those of the R5F port (proven on the board) and of the SDK `cslr_soc_baseaddress.h`; the SDK does not contain a
separate HSM-M4-local map for these peripherals (`cslr_soc_hsm_baseaddress.h` only has ROM, RAM and the M4 core peripherals), and its
HSM PKA driver (`pka.c`) uses the same `pkaBaseAddr`. `TI_HW_DTHE_SECURE_ALIAS=1` selects the secure AES/SHA pages.

Enable sequence (from the SDK drivers, TRM-level):
* PKA: `PKA_enable()` writes the PKA_CLK_CTRL register (all internal clocks on), waits for the clock status and loads the sequencer
  firmware (done by the SDK `pka.c` on the first `AsymCrypt_open`).
* TRNG: `RNG_setup()` programs TRNG_CONFIG / alarm / FRO enable and sets TRNG_CONTROL.ENABLE_TRNG; `trng_hw.c` then raises SAMPLE_CYCLES to
  128 and runs the continuous health tests (flags, stuck / repeated block).
* DTHE AES: soft reset (`SYSCONFIG.SOFTRESET`, wait `SYSSTS.RESETDONE`), DMA requests off. DTHE SHA needs no reset.
* Engine resets: HSM_CTRL (SoC 0x47000000) has one reset control per engine, field ASSERT [2:0], reset value 0 (= released):
  HSM_DTHE_RST_CTRL +0xA0, HSM_EIP57T_RST_CTRL (SHA) +0xA4, HSM_EIP76D_RST_CTRL (TRNG) +0xA8, HSM_EIP29T2_RST_CTRL (PKA) +0xAC.
  The HSM boot code normally leaves them released; `TI_HW_RELEASE_ENGINE_RESETS=1` makes `ti_hw_init()` write 0 to all four.
  Not verified on the board.
* Firewall: the DTHE slave firewall (`CSL_FW_DTHE_SLV`, config 0x40120000, region 0xCE000000, 16 MB) is configured by the boot code
  for the HSM master; whether a different set-up is needed for the M4 running TF-M is a board question.

## Licences

`psa_driver/` is TI code derived from the MCU+ SDK (BSD-3-Clause as the SDK); `ti_psa_ecdsa.c` and `ti_psa_rsa.c` carry portions derived
from Mbed TLS (Apache-2.0 OR GPL-2.0-or-later, headers kept). `low_level/` is BSD-3-Clause (TI headers kept). Nothing from the TI HSM
firmware sources (TIFS) is used.

## Not tested on hardware

This directory was build-tested only (arm-zephyr-eabi GCC 12.2, Cortex-M4, inside TF-M). See the TF-M platform report for the list of
board checks.
