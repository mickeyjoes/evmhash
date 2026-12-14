# Standard signature transport and validation

**Finding as of 14 December 2026.** A 7,856-byte signature in the ordinary `PackedUserOperation.signature` field fails the canonical ERC-7562 size rule even before execution. Independent execution costs also exceed the cap for the specific wallet examined. These findings do not prevent direct transactions, private arrangements or new wallet designs.

## 1. Encoding

[ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) specifies five static fields (sender, nonce, accountGasLimits, preVerificationGas, gasFees) and four dynamic fields (initCode, callData, paymasterAndData, signature). The [Solidity ABI](https://docs.soliditylang.org/en/latest/abi-spec.html#formal-specification-of-the-encoding) puts all nine values or offsets in the head and a length word in every dynamic tail. With $P(x)=32\lceil x/32\rceil$, the minimal canonical tuple body for fixed field lengths is

$$
9(32)+4(32)+P(i)+P(d)+P(p)+P(s).
$$

Set $i=d=p=0$ and $s=7856$. The signature needs 16 bytes of padding. The result is $288+128+7872=\mathbf{8288}$. The word outside the dynamic tuple in `abi.encode(op)` increases it to 8,320. This distinction matters when comparing implementations. ERC-7562 speaks of a packed, ABI-encoded operation. The conclusion is the same even using the more favorable body alone. The minimal body is 96 bytes too long, the single argument 128. At most 7,776 raw signature bytes fit the otherwise empty body or 7,744 with the outer offset. The corresponding raw reductions are 80 or 112 bytes.

| Representation | Empty operation call | 36-byte call for rotation |
|---|---:|---:|
| Signature value | 7,856 | 7,856 |
| Body | 8,288 | 8,352 |
| `abi.encode(op)` | 8,320 | 8,384 |
| `validateUserOp` calldata | 8,388 | 8,452 |
| `handleOps([op],beneficiary)` calldata | 8,420 | 8,484 |
| Internal `verifyPure` calldata | 8,196 | 8,196 |

The validation call adds 4 selector bytes and three head words to the body. The one-operation bundle adds a selector, two head words, an array length and an element offset. `verifyPure` uses an unrelated four-dynamic-argument ABI. Python eth-abi and ethers independently obtained all sizes. Both VM traces checked the actual nested validation bytes.

This assumes canonical ABI encoding, an already initialized account, the entire unchanged signature in its standard field, and no additional transport mechanism. Noncanonical tail aliasing, state references, a different proof, compression of structured data or aggregation change the assumptions. A faster native signature check alone cannot shrink this field.

## 2. Admission and gas boundaries

Under [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations), LIM-010 caps packed size at 8,192. LIM-060 requires each applicable verification limit to be **below** 500,000. LIM-030 requires 4,000 slack above validation usage. Taking a difference of 4,000 as sufficient gives at most $499999-4000=495999$ usable gas. Any stricter reading tightens the conclusion. LIM-070 also requires serialization cost plus 50,000 for preVerificationGas. Paying more preVerificationGas cannot increase the separate size or verification cap.

OP-012 allows GAS immediately before a call. Disassembly confirms all GAS instructions in the two E0 runtimes immediately precede STATICCALL. Their only target, the state-independent SHA-256 precompile, is covered by OP-062. OP-020 separately forbids relying on out-of-gas reverts during validation. No complete bundler-rule evaluation or admission test is claimed. These are canonical mempool rules. A locally executed EntryPoint bundle with oversized data and a high gas limit can still succeed.

## 3. Independent wallet measurement

Both Py-EVM and EthereumJS interpreted the npm EntryPoint 0.8.0 constructor locally at the same synthetic address. Runtime Keccak-256 was `0x2241297f4989ab487153c7a5e36fd67d464a378e511184813cbaf6832f880352`. The package's [EntryPoint](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/contracts/core/EntryPoint.sol), [operation library](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/contracts/core/UserOperationLib.sol) and [tuple definition](https://github.com/eth-infinitism/account-abstraction/blob/v0.8.0/contracts/interfaces/PackedUserOperation.sol) matched the tag's source blobs. The packaged artifact was used as distributed. Source-to-artifact recompilation of EntryPoint was outside scope.

The state uses Prague, chain 31337, base fee 1 wei, priority 1 wei, max fee 2 wei, and a preexisting account with a stored 32-byte public test key and a prefunded deposit. Account, key slot and external verifier begin cold. Nonce starts at zero. No paymaster, factory, aggregator, access list or authorization is present. A single operation has `callGasLimit=35000`, `preVerificationGas=250000` and `verificationGasLimit=1500000` to permit measurement outside admission policy. A zero call allowance is only a historical control.

The E0 signer used the EntryPoint's `getUserOpHash`. E1 recomputed the EIP-712 hash separately with ethers using domain ERC4337, version 1, the chain and EntryPoint. It signed the 32 bytes with OpenSSL in Pure mode with empty context. The EthereumJS runs checked each hash against the nested account call and each success against the event, nonce value in the event and resulting account key. The outer transaction sender was simulated. No live chain, signing account or bundler was used.

| Gross gas in each run | Wide empty | Compact empty | Wide rotation | Compact rotation |
|---|---:|---:|---:|---:|
| Verifier | 559,965 | 564,375 | 559,965 | 564,375 |
| Account excluding verifier | 8,098 | 8,098 | 8,098 | 8,098 |
| Total account | 568,063 | 572,473 | 568,063 | 572,473 |
| EntryPoint through AA26 excluding account | 36,254 | 36,254 | 36,286 | 36,286 |
| **Through AA26** | **604,317** | **608,727** | **604,349** | **608,759** |
| **Through AA26 plus 4,000** | **608,317** | **612,727** | **608,349** | **612,759** |
| preOpGas less preVerificationGas | 604,428 | 608,838 | 604,460 | 608,870 |
| Latter plus 4,000 | 608,428 | 612,838 | 608,460 | 612,870 |
| Entire handleOps frame | 621,518 | 625,928 | 647,123 | 651,533 |
| One-op transaction | 770,494 | 774,904 | 796,607 | 801,017 |

The empty Wide run consumed $559965+8098+36254=604317$ gas between GAS reads at runtime PCs 14533 and 15170 in `_validatePrepayment`. The readings were 3,998,034 and 3,393,717. **608,317 combines the measured interval and a policy allowance.** The next GAS read at PC 15255 gave 3,393,606 and a difference of 604,428, confirmed by decoding `innerHandleOp`. The additional 111 gas explains the two boundaries. None of these counters is a universal gas quote. Changing the signed limit changes the hash and can change the WOTS+ work.

For the empty bundle the standard calldata charge is 127,976. Bundle intrinsic gas is 148,976 and the EIP-7623 floor is 340,940. The corresponding rotation values are 128,484, 149,484 and 342,210. Calldata is paid once. For the empty case the LIM-070 check gives 177,340 for the tuple or 177,480 for the single argument. Even using the entire bundle gives 177,976. ERC-4337 also requires allowance for the intrinsic share, EntryPoint and memory work, bundle position, potential paymaster and authorization costs and a calldata floor estimate. The Wide empty-call preOpGas interval less preVerificationGas plus 10% of call gas is 607,928, above the $6T=191964$ incremental floor threshold here. The 250,000 allocation is an experimental choice.

## 4. A signed operation with a quantified shortfall

Both operations were signed again at 499,999. Both E0 variants received 484,513 after wrapper expenses and [EIP-150](https://eips.ethereum.org/EIPS/eip-150) forwarding. EntryPoint reported AA23 for both builds in both shapes. The stand-alone ample-gas checks confirmed the validity of both signatures. This separates a resource failure from a false signature.

The [rotation at the cap](../inputs/op-rotation-cap.json) signs `0x0ec1b64d899651bc3f39e6ccb962af2ab74c340af8990a9cf5f1755bff447568`. Its seven step counts are 315, 300, 300, 255, 255, 255 and 300. Thus $W=1980$ and $N=2235$. A complete check needs 242,856 precompile gas plus 223,500 warm gas. The [empty-stack argument](GAS.md) adds at least 22,350, giving **488,706**. This exceeds **484,513** by **4,193** even before counting most verifier instructions. With sufficient gas the measured verifier costs were 585,375 Wide and 589,785 Compact.

This last comparison is conditional on keeping the same forwarding wrapper and one-call-per-digest architecture. The independent stack bound alone for this rotation is below 495,999. The separate 497,556 SHA-plus-access witness is not an operation hash. The size calculation needs neither example.

## 5. Direct application comparison

The independent E0 replay also reproduced a separate 8,004-byte direct rotation using a domain-bound digest, nonce increment and key update. Compact used 578,895 verifier gas plus 33,419 surrounding gas, with a calculated transaction total of 759,674. Wide totaled 755,264, the fastslhdsa adapter 876,907 and Glaux 1,032,024. Immediate replay was rejected by the local harness. This example bypasses EntryPoint and excludes initialization. It is a benchmark fixture only.

Evidence is in the [Py-EVM records](../evidence/account.json), [EthereumJS wallet records](../evidence/ethereumjs-wallet.json), [ample-gas controls](../evidence/ethereumjs-controls.json) and [reference transcripts](../evidence/independent.json).
