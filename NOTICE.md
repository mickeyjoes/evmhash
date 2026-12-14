# Authorship and third-party notices

Mickey Joe is the researcher and publisher of CryptoOps EVMHASH. The research and preparation of this release used AI assistance, including OpenAI Codex for release engineering, documentation and the upstream benchmark comparison. The independent checks use separate code paths and execution engines. They are finite experiments and carry no third-party security assurance.

The [MIT license](LICENSE) covers original EVMHASH work, including the emitter, caller interface, generated runtimes, independent reference, analysis and comparison glue. The original distribution terms and credits below apply to third-party material, including copies in the [frozen E0 package](inputs/CRYPTOOPS_EVMHASH_E0.zip). References to paths inside that archive omit its top directory.

| Material | Attribution and terms |
|---|---|
| Glaux verifier, kit, fixture conversion, fork probe, reports and later context corpus | Copyright 2026 Samuele Martinalli. [MIT](implementation/GLAUX-LICENSE), [kit notice](implementation/GLAUX-NOTICE), [standalone verifier notice](implementation/GLAUX-VERIFIER-NOTICE). See `upstream/GlauxSlhVerifier.sol`, `upstream/bench/`, `tests/ForkProbe.t.sol`, `fixtures/pure-context-extended.jsonl` and the baseline evidence. The additional context cases trace to [siriusthemaster’s pq-measure](https://github.com/siriusthemaster/pq-measure/tree/23769305ac8707866a084b3a59a48a2cf0d2224e/slh). |
| fastslhdsa Solidity library and configuration | Copyright 2026 Georgios Konstantopoulos. Distributed under its [MIT option](implementation/FASTSLHDSA-LICENSE-MIT). The `upstream/fast/FastAdapter.sol` ABI wrapper is local comparison code. |
| Forge Standard Library | Contributors to Forge Standard Library. [MIT](implementation/FORGE-STD-LICENSE-MIT) and [Apache 2.0](implementation/FORGE-STD-LICENSE-APACHE). Sources and license texts in `upstream/bench/lib/forge-std/`. |
| NIST ACVP-Server sample data | Public domain in the United States per the kit’s notice. See `upstream/bench/corpus/acvp/MANIFEST.json` for revisions and digests. |

**Public test data only.** The ACVP key-generation and signing samples include public example secret keys. Synthetic messages, accounts, signatures and fixed seeds are reproducibility data. Anyone can use those keys. Never reuse them for real funds, identities or permissions.

[Sources](SOURCES.md) records implementation revisions, QEDK’s MIP-24 and other prior work. Dependencies installed separately remain subject to their own terms. No endorsement by NIST, Ethereum or any referenced project is implied.
