# low_level

Engine code of the TI MCU+ SDK `source/security/security_common/drivers/crypto` (BSD-3-Clause, TI licence headers kept) as used by the
HSM runtime of the AM263Px, copied **verbatim** from the public MCU+ SDK (AM263Px, branch `mbedtls-4.1-public`, commit d6033c6ad):

| File here | SDK file |
|---|---|
| `src/pka.c`, `include/security_common/drivers/crypto/pka/pka.h` | `pka/pka.c`, `pka/pka.h` (PKA EIP-29T2, HSM-native variant: `SOC_AM263PX` and not `__ARM_ARCH_7R__`) |
| `src/rng.c`, `include/.../rng/rng.h` | `rng/rng.c`, `rng/rng.h` (TRNG EIP-76) |
| `src/crypto_util.c`, `include/.../crypto_util.h`, `include/.../asym_crypt.h` | `crypto_util.c/.h`, `asym_crypt.h` |
| `include/.../pka/hw_include/cslr_cp_ace.h`, `cslr_eip_29t2_ram.h`, `include/.../dthe/hw_include/cslr_aes.h`, `cslr_sha.h` | same names (register layer) |

Not copied: `pka/eip29t2_firmware.[ch]` (PKA sequencer firmware, "Texas Instruments Text File License" with an Inside Secure notice,
not BSD-3): the build takes it from the SDK (`TI_AM263PX_PKA_FW_DIR`). The TI-internal `tifs_*` files are not used.

`include/kernel/dpl/*.h` and `include/drivers/hw_include/{cslr.h,csl_types.h,cslr_soc.h}` are NOT SDK files: they are small
replacements written for this port, so that the BSD sources compile without the MCU+ SDK DPL / CSL (timing from `psa_driver/ti_psa_hw.c`).
