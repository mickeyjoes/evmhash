# EVMHASH

[![DOI 10.5281/zenodo.25216994](https://zenodo.org/badge/DOI/10.5281/zenodo.25216994.svg)](https://doi.org/10.5281/zenodo.25216994)

**Pure SLH-DSA-SHA2-128s verification on the EVM**

Mickey Joe · CryptoOps · [v0.1.0](https://github.com/mickeyjoes/evmhash/releases/tag/v0.1.0) · 14 December 2026

**Unaudited research prototype.** Use only for offline evaluation. All sample keys, seeds and synthetic accounts are public test material, unsuitable for real funds or authorization.

E0Compact verifies the [Glaux 32-byte message fixture](inputs/openssl-message-32.json) in **560,745 verifier gas** with **3,905 bytes** of runtime. It calls Ethereum’s existing SHA-256 precompile at `0x02`. The bytecode shares one 15-step WOTS+ routine across 245 chains. A digit selects the first step to execute, so the routine needs no loop counter or conditional branch between steps.

## Matched measurements

The four builds use the same `verifyPure(pk, ctx, message, sig)` ABI. Prague and Osaka gave the same results on `openssl-message-32`, a valid signature with empty context. The verifier column counts the callee frame, including decoding and SHA-256 calls. The standalone transaction includes intrinsic gas and the EIP-7623 floor, with no wallet.

| Implementation | Verifier gas | Runtime bytes | Standalone transaction gas |
|---|---:|---:|---:|
| Glaux v0.1.0 | 826,860 | 2,058 | 975,456 |
| fastslhdsa with pinned external adapter | 677,565 | 14,771 | 826,161 |
| **E0Compact** | **560,745** | **3,905** | **709,341** |
| E0Wide | 556,335 | 13,962 | 704,931 |

Compact saves **266,115 verifier gas (32.18%)** relative to Glaux and **116,820 (17.24%)** relative to the adapter on this input. Its standalone transaction saves 27.28% relative to Glaux. Across [128 consecutive deterministic test messages](evidence/rows.csv), Compact averaged 561,652.5 verifier gas against Glaux’s 828,052.66, a **32.17%** reduction by ratio of means. A separate high-cost example is excluded from the sample.

[Measurements and settings](analysis/BENCHMARK.md) · [Results CSV](evidence/benchmark.csv) · [Per-call breakdown](evidence/trace.json)

## Reproduce

From a clean checkout or extracted release on Linux with Bash, GNU coreutils and Python 3.12, run

```sh
sha256sum --check --quiet SHA256SUMS
bash reproduce.sh quick
```

Quick mode checks integrity, reconstructs Compact in memory and checks the reference results without executing the EVM. For independent VM replay use `bash reproduce.sh cross`. For the original build, benchmarks and VM replay use `bash reproduce.sh full`. See [prerequisites and expected output](REPRODUCE.md) before running either. Package installation may need registry access. Experiments need no RPC or external signer.

## Review the implementation

- [Emitter](implementation/assemble.py) · [Solidity caller interface](implementation/IE0.sol) · [Runtime](implementation/build/E0Compact.runtime.hex) · [Initialization bytes](implementation/build/E0Compact.init.hex) · [Jump map](implementation/build/E0Compact.map.json)
- [E0Wide](implementation/README.md#e0wide) repeats the suffix at 35 sites. It saves 4,410 gas on a complete evaluation for 10,057 additional runtime bytes.
- The SHA-256 of the [raw Compact runtime](implementation/build/E0Compact.bin) is `cdb18f2c0267c29eec31e4d2c688e7199e139721cac31e44620d211a7cfbdf8b`.

Only **Pure SLH-DSA-SHA2-128s** is supported, with a 32-byte key, context up to 255 bytes and a 7,856-byte signature. A digest supplied as the message still uses Pure framing. HashSLH-DSA and other parameter sets are outside scope. A revert or exceptional halt supplies no verdict. [Call semantics and failure behavior](analysis/SEMANTICS.md)

## Evidence and limits

The original 954 benchmark comparisons include Python models and simulated transports. A separate replay covered 269 rows across four builds on two forks, yielding 2,152 expected returns. All 2,115 ordered SHA-256 inputs matched on the named fixture. The [independent Python reference](check/reference.py) and [EthereumJS replay](check/evm.mjs) agreed on 124,500 SHA-256 input occurrences across 62 standalone calls and four completed EntryPoint runs. Four capped failures are excluded. [Transcript fingerprints](evidence/transcripts.csv) · [Verification evidence](evidence/independent.json)

- **Mathematical bounds.** For complete verification of a 32-byte message and empty context, Compact costs `110625 + 242W` and Wide costs `106215 + 242W`, where W counts WOTS+ steps. The schedule bounds of 974,565 and 970,155 gas are algebraic. Forced hash outputs exercised the endpoints. No valid maximum-cost signature was demonstrated. [Derivation and length adjustments](analysis/GAS.md)
- **Wallet validation.** A synthetic prefunded EntryPoint v0.8.0 experiment measured 608,727 gas through the validation check for Compact, or 612,727 including 4,000 slack. The ordinary inline signature alone forces a minimum packed tuple body of 8,288 bytes (8,320 as one ABI argument), above the 8,192-byte ERC-7562 limit. This route does not fit the standard ERC-4337 mempool. Other wallet designs need separate analysis. [Wallet accounting](analysis/USEROPERATIONS.md)

Finite agreement cannot establish universal equivalence or production security. There is no audit, NIST certification or official Ethereum endorsement.

## Credit and citation

[Zenodo archives EVMHASH v0.1.0](https://zenodo.org/records/25216994) as open-access research software. For this version and its measurements, cite [DOI 10.5281/zenodo.25216994](https://doi.org/10.5281/zenodo.25216994).

The [research article](https://mickeyjoe.com/research/evmhash/) covers the design, reproducible benchmarks and limitations. Glaux [merged the optional comparison](https://github.com/glaux-eth/fips205-evm-bench/pull/7). Its CI skipped that comparison and did not independently reproduce the gas measurements.

Samuele Martinalli’s Glaux verifier and benchmark supply the baseline. Georgios Konstantopoulos’s fastslhdsa supplies the second comparison. QEDK’s MIP-24 already gives the tweakable-hash bounds and 15-step spacing. See [sources and prior art](SOURCES.md) and the [revision ledger](inputs/source-ledger.json) for the complete comparisons and fixture credits.

[MIT license](LICENSE) · [Authorship, AI assistance and third-party notices](NOTICE.md) · [Cite this version](CITATION.cff)
