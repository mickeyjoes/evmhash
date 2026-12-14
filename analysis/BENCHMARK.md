# Benchmark and candidate decision

## Matched comparison

The fixture is [`openssl-message-32`](../inputs/openssl-message-32.json) from [glaux-eth/fips205-evm-bench](https://github.com/glaux-eth/fips205-evm-bench/tree/2115efa1145e82d02e42d5eac705a3a857acb183), commit `2115efa1145e82d02e42d5eac705a3a857acb183`. It is a valid Pure SLH-DSA-SHA2-128s signature over 32 bytes, empty context. The 8,196-byte calldata SHA-256 is `cd011d86c845d21f28eb5f14df3c47dada74c584e9f731b42352f9a1637a6c3a`.

| Build | How it was produced | Runtime bytes | Gas in callee | Gross one-call transaction |
|---|---|---:|---:|---:|
| Glaux v0.1.0 | solc-js 0.8.28, Prague, 10,000 runs | 2,058 | 826,860 | 975,456 |
| fastslhdsa | solc-js 0.8.38, Osaka, 200 runs, external adapter | 14,771 | 677,565 | 826,161 |
| Compact | direct assembly, one shared suffix | 3,905 | 560,745 | 709,341 |
| Wide | direct assembly, 35 copies | 13,962 | 556,335 | 704,931 |

Solidity builds use optimization, legacy pipeline (`viaIR=false`) and `metadata.bytecodeHash=none`. Glaux uses `0.8.28+commit.7893614a` and fastslhdsa uses `0.8.38+commit.1835d247`. The latter adapter has one external function and directly calls `SLHDSA_SHA2_128s.verify(pk,m,ctx,sig)`. Its public order is `pk,ctx,m,sig`. All three library files, the license and the original compiler configuration match [revision d0f1c384](https://github.com/gakonst/fastslhdsa/tree/d0f1c3846f02935dab4540b4b61a2571e7b649de/solidity). The adapter is E0 comparison code. Disabling the metadata hash is a benchmark choice. These settings reproduce the named builds. Other compiler settings could yield different results.

The Forge driver compiled for Prague with solc-js 0.8.28 and 10,000 runs. Both profiles ran the same deployed bytes. CLZ and maximum MODEXP length probes distinguished Prague and Osaka. Executing the Osaka-targeted adapter on Prague succeeded for these inputs. This supplies no blanket compatibility guarantee for Osaka-targeted code. The pinned SHA-256 and Keccak hashes are in [trace.json](../evidence/trace.json).

`vm.lastCallGas().gasTotalUsed` after each STATICCALL counts decoding in the callee, computation, SHA children and return. The outer call, preparation, account, calldata fee and deployment are excluded. Every normal call was checked for success, exactly 32 output bytes and the expected ABI boolean. E1 also checked canonical bytes directly in EthereumJS. Runtime lengths refer to deployed code.

The reference calldata has 295 zero and 7,901 nonzero bytes. Thus $T=295+4(7901)=31{,}899$ calldata tokens. For a non-creation transaction with no access list, authorizations or refunds, the [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) estimate is

$$
G_{\rm tx}=\max(21000+4T+G_{\rm execution},\ 21000+10T).
$$

The ordinary intrinsic cost is 148,596 and the floor is 339,990. EthereumJS independently returned the table totals in local mock transactions. Compact saves 27.28% on this transaction, Wide 27.73%. Transaction savings can vanish under the floor. For `context-256-extended`, both E0 frames cost 721 while all four transactions cost 350,410. A separate valid 65,536-byte message costs 573,151 in Compact and 568,741 in Wide. Both transactions cost 2,954,190.

## What changes in the fixture

All builds execute the **same ordered 2,115 SHA inputs**, including 1,860 WOTS+ chain steps. For this input the ordered stream of big-endian uint32 lengths followed by full preimages has SHA-256 `74d34aafcc8afc23e949a681fdf75f5e167341485ac7049027f2a18654438bce`. Full trace comparison occurred before summarization.

| Exclusive cost | Glaux | fastslhdsa | Compact | Wide |
|---|---:|---:|---:|---:|
| SHA-256 | 229,896 | 229,896 | 229,896 | 229,896 |
| Warm call access | 211,500 | 211,500 | 211,500 | 211,500 |
| Stack operations | 177,724 | 142,933 | 66,502 | 64,297 |
| Jumps and destinations | 111,056 | 35,058 | 6,751 | 4,546 |
| Arithmetic, bit operations and comparisons | 74,169 | 44,071 | 25,062 | 25,062 |
| Memory, copies, expansion, calldata, value, GAS and return size | 22,515 | 14,107 | 21,034 | 21,034 |

The residual after SHA-256 and access is 385,464 for Glaux, 236,169 for fastslhdsa, 119,349 for Compact and 114,939 for Wide. Most of the saving comes from fewer stack operations and jumps. The nested opcode totals in the trace already include their children. Never add the address subset or SHA child costs twice.

## Sample and coverage

The sample uses 128 consecutive indices starting at zero. Each message is SHA-256 of the ASCII prefix `CryptoOps EVMHASH E0 synthetic digest ` (including the final space) and a four-byte big-endian index. The signer cycles through ten public ACVP key examples, using deterministic OpenSSL Pure signing and an empty context. The sample is reproducible and correlated through key reuse. Index 546 was selected separately for high work and is excluded from these estimates.

| Callee | Minimum | Mean | Median | p95 | Maximum |
|---|---:|---:|---:|---:|---:|
| Glaux | 753,685 | 828,052.66 | 826,885 | 865,830 | 895,100 |
| fastslhdsa | 619,792 | 678,187.56 | 677,312 | 707,887 | 731,019 |
| Compact | 506,295 | 561,652.50 | 560,745 | 589,785 | 611,565 |
| Wide | 501,885 | 557,242.50 | 556,335 | 585,375 | 607,155 |

Means are displayed to two decimals. Median averages the two center values. p95 is nearest rank, observation 122. Using one minus the ratio of sample means, Compact saves 32.17% against Glaux and 17.18% against fastslhdsa. Wide saves 32.70% and 17.83%. The fixture's 32.72% describes the faster of the two builds there. It is neither an upper limit on savings nor the sample mean.

| Evidence | Outcome |
|---|---|
| Upstream | 10 Python tests and 19 Forge tests per fork. 106 rows × 3 transports × 3 profiles = 954 matches. Python is one profile. Arc and draft EIP-8538 are local models or simulations. |
| Four-way test | 106 original + 34 extension + 128 samples + 1 selected = 269 rows, 262 distinct ABI inputs. Four builds on two forks yield 2,152 successful expected-return checks. 156 true, 86 full false, 27 early false per build and fork. |
| Additional E1 checks | 24 transactions from 3 controls × 4 builds × 2 forks. Another 14 Compact checks use deterministic and hedged Pure ACVP sigGen samples. Five new positive/negative pairs exercise both variants. Four ample-gas transactions check the two capped operation signatures with both variants. Total 62. |
| Wallet checks | Four completed EntryPoint runs and four separately signed capped runs in EthereumJS. The four successes and 62 standalone calls account for 124,500 matched SHA inputs across executions. Capped runs check only the observed prefix. |

The first 140 rows contain 133 distinct inputs. The 34-row extension contributes 31 distinct payloads and contains four positives. Repeated records retain their original test IDs. The upstream comparison count and the four-way execution count overlap in cases. Neither is a count of independent random signatures.

## Selection

Both candidates share the same parser, hash framing, accumulator, FORS and hypertree code generator. Compact has one suffix, 35 return labels and an indirect return. Wide has 35 copies and no shared return. E1 checked all step encodings, strides and dispatch constants. Compact has 41 static SHA call sites versus 551 for Wide. Maximum stack height measured 10 words in each on this fixture. The emitter controls correctness of both.

Compact gives up 0.79% relative to Wide's frame while reducing runtime size by 72.03%. At 200 gas per deposited byte the difference is 2,011,400, recovered by Wide after 457 full verifications on a code-deposit-only comparison. This ignores constructor, transaction, data costs and any floor effects. Both fit the EIP-170 size limit. Both require generated bytecode, a separate external interface and careful review of jump targets and memory reuse. Integration effort for callers is the same. The smaller review surface and near-identical cost favor **Compact**.
