# Reproducing EVMHASH v0.1.0

Download `evmhash-v0.1.0.zip` and `SHA256SUMS` from the [release](https://github.com/mickeyjoes/evmhash/releases/tag/v0.1.0). In the download directory run

```sh
sha256sum --check SHA256SUMS
unzip evmhash-v0.1.0.zip
cd evmhash-v0.1.0
```

The outer manifest checks the ZIP. The manifest inside the directory checks the published files. Alternatively, clone the repository at tag `v0.1.0` and start at the next step. The release packages the E1 evidence and scripts with public documentation, license files and the exact Wide artifacts from E0.

Use an extracted copy and run commands at its root. Linux x86-64 was used. No RPC, testnet, public deployment or external signer is involved. The archive contains public sample secret keys. They are deliberately unsuitable for any account with value.

```sh
sha256sum --check --quiet SHA256SUMS
bash reproduce.sh quick
```

For the complete run, use `bash reproduce.sh full`. The optional middle mode is `bash reproduce.sh cross`. Choose one execution mode to avoid duplicate work.

| Mode | What it does | Requirements |
|---|---|---|
| `quick` | Checks all hashes, E0 pins, recorded logs, Compact, both schedules, exact probability counts, the E1 verifier on all 269 rows and the benchmark table. Does not execute an EVM. | Bash, GNU coreutils, Python 3.12 |
| `cross` | Independently reconstructs the four operation signatures and boundary cases. Uses the archived binaries in a second execution stack, compares all SHA inputs in completed runs and checks deterministic JSON/CSV outputs. | Above plus Node, npm and OpenSSL with SLH-DSA |
| `full` | Runs E0's original offline build and replay, then the E1 cross-check. E0 compares regenerated files to its frozen binaries and data, which E1 then uses. | Above plus make and Python venv/pip |

The driver creates a temporary working tree and cleans it on exit. Package installation needs normal registry access or populated local caches. The actual experiments work offline. To use a populated npm cache exclusively, set `npm_config_offline=true`. For pip an offline wheelhouse may be used with `PIP_NO_INDEX=1` and `PIP_FIND_LINKS`. Keep Python assertions enabled. E1 ran the full E0 rebuild once and the packaged E1 cross-check separately. The full mode combines those stages. No binaries need installing globally.

## Environment and steps

The verification host provided Python 3.12.16, Node 24.24.0, npm 11.21.3 and OpenSSL 3.5.10. Check `openssl list -signature-algorithms` for `SLH-DSA-SHA2-128s`. The bundled E0 npm lock pins Linux amd64 Forge and Cast 1.7.1, solc-js 0.8.28 and 0.8.38, and the EntryPoint 0.8.0 artifact. Its Python requirements include Py-EVM 0.12.1b1 and eth-abi 6.0.0. The E1 [npm lock](check/package-lock.json) adds EthereumJS VM 10.1.3 and ethers 6.17.0. The npm locks record package integrity. E0 Python pins are by version.

1. [unpack.py](check/unpack.py) checks the entire ZIP before extraction, validates the manifest and compares repository Git blob IDs. E0 `quickcheck.py` then independently checks the package's own pin list. The source ledger is a dated record of the remote checks. Offline reproduction uses that record, without requerying GitHub.
2. E0 `reproduce.sh` regenerates the corpus with OpenSSL, runs the upstream unit tests, executes Forge profiles, compares the three upstream reports and compiles all local runtimes. It regenerates the synthetic data and selected tail directly, then runs the differential tests, Py-EVM traces, boundary controls and EntryPoint measurements. Its temporary cleanup was replaced with log retention in the evidence-capture copy only. The included E0 archive retains its original cleanup. Timings and log order vary. The missing optional Foundry signature-cache warning has no effect on these tests.
3. E1 [reference.py](check/reference.py) builds full 32-byte addresses and hashes with Python's standard library. [statics.py](check/statics.py) disassembles the two runtimes and independently constructs the exact WOTS+ multiplicities. [audit.py](check/audit.py) compares the newly computed transcripts, calldata, costs and verdicts with the recorded executions. This stage also regenerates deterministic public test signatures. Length-prefixed SHA input streams are temporary.
4. [evm.mjs](check/evm.mjs) uses separate ABI and EIP-712 encoders and an independent in-memory VM. The outer unsigned test envelopes use a fixed synthetic sender. Standard VM gas accounting and receipt generation run locally. The script verifies each completed SHA child against the expected input stream and output, observes gas reads at the EntryPoint, checks the validated payloads and examines the success event or AA23 failure. It also verifies capped-operation signatures separately with sufficient gas.
5. [tables.py](check/tables.py) reconstructs the [benchmark CSV](evidence/benchmark.csv) and checks the public examples. The driver compares E1's deterministic files byte for byte. A successful full run ends with `PASS | full | E1 evidence matched byte for byte`.

## Evidence map

- [Integrity](evidence/integrity.log), [E0 quick check](evidence/quick.log), [fresh replay console](evidence/replay.log) with working path prefixes normalized and [upstream reports](evidence/baseline/reports/reproduction.md).
- [Prague](evidence/prague.log) and [Osaka](evidence/osaka.log) log one row per case in the order `id expected Glaux Wide Compact fast calldataSHA256` after the `E0` prefix. Join by ID. [Rows](evidence/rows.csv), [trace](evidence/trace.json), [boundaries](evidence/boundaries.json) and [wallet](evidence/account.json) were regenerated during E1.
- [Independent calculation](evidence/independent.json), [269 ordered SHA transcript fingerprints](evidence/transcripts.csv), [standalone transactions](evidence/ethereumjs-frames.json), [wallet experiments](evidence/ethereumjs-wallet.json), [ample-gas controls](evidence/ethereumjs-controls.json) and [VM console](evidence/ethereumjs.log). The [cross-check run log](evidence/cross.log) records the deterministic comparison.
- The [E0 input](inputs/CRYPTOOPS_EVMHASH_E0.zip) holds all original source, public vectors, upstream licenses and comparator binaries. The release ZIP has a separate checksum file. Each internal manifest excludes only itself.
