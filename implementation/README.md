# E0Compact · standalone research verifier

This directory contains the unmodified bytecode generator, Solidity interface and generated Compact and Wide artifacts. Offline evaluation only. The verifier has no mutable configuration. It neither interprets application authorizations nor keeps a nonce.

## Verify the build

Run `python3 check_compact.py` here with normal Python 3.12. The script rebuilds in memory, checks the raw and hexadecimal encodings, reconstructs the ten-byte init prefix and verifies the label map. No compiler or package installation is needed. Running `python3 assemble.py` in a working copy emits both Compact and the Wide comparator into `build/`.

| Artifact | Meaning |
|---|---|
| [assemble.py](assemble.py) | Direct legacy-EVM emitter. `build(True)` chooses the shared suffix. |
| [IE0.sol](IE0.sol) | External caller interface only |
| [E0Compact.bin](build/E0Compact.bin) | Raw 3,905-byte runtime |
| [E0Compact.runtime.hex](build/E0Compact.runtime.hex) | Same bytes as 0x-prefixed hex |
| [E0Compact.init.hex](build/E0Compact.init.hex) | 3,915 bytes of initialization code including the runtime |
| [E0Compact.map.json](build/E0Compact.map.json) | Offsets into runtime code |

Runtime SHA-256 is `cdb18f2c0267c29eec31e4d2c688e7199e139721cac31e44620d211a7cfbdf8b`. Runtime Keccak-256 is `0x069ad0b3021e09ce7cf3b66f5dabc3b773a8e5d920c14e2bd3b392a461b213ab`. Hash the decoded runtime bytes to check either value.

## E0Wide

The alternative uses the same ABI and the same emitter with `build(False)`. It repeats the WOTS+ suffix at 35 sites, saving 4,410 gas per complete check at a cost of 10,057 extra runtime bytes. The [raw 13,962-byte runtime](build/E0Wide.bin) has SHA-256 `0231dc2bad14f21c9e6d61af9f8d42b042948d737ee0bd51cdf44b14f2849974`. [Runtime hex](build/E0Wide.runtime.hex) · [Initialization hex](build/E0Wide.init.hex) · [Jump map](build/E0Wide.map.json)

## Scope of the call

`verifyPure(bytes,bytes,bytes,bytes)` has selector `0x3187b2d4`. Pass the 32-byte public key, 0–255 byte context, original message bytes and 7,856-byte signature, in that order. The message may be empty. A supplied application digest remains a Pure message. There is no HashSLH-DSA endpoint, generic internal-mode hook, external library link or Solidity inheritance implementation.

The result on a completed supported call is one 32-byte ABI boolean. Invalid typed lengths yield false. Treat any revert, exceptional halt or unexpected response as no verdict. The only external computation is the standard SHA-256 precompile at `0x02`. The bytecode uses `PUSH0`. Testing covered Prague and Osaka. The variable-cost schedule, call forwarding and memory expansion prevent use of the fixture gas as a general limit.

[Reference input](../inputs/openssl-message-32.json) and [positive high-cost input](../inputs/fresh-546.json) include public signatures. The full reproduction driver and [review](../analysis/SEMANTICS.md) are one directory up.

## Provenance

The original emitter and interface retain their MIT identifiers. [Glaux license](GLAUX-LICENSE), [Glaux notice](GLAUX-NOTICE) and [fastslhdsa MIT license](FASTSLHDSA-LICENSE-MIT) are retained for credit to the comparison projects. Their original sources and notices are preserved in the supplied E0 archive. See [the attribution record](../SOURCES.md). This candidate remains unaudited.
