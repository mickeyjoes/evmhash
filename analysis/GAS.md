# Verification gas from the WOTS+ checksum

Assume the Prague or Osaka schedule, the ordinary EVM stack, enough gas to finish, correctly decoded inputs of supported lengths, and a conforming SHA-256 precompile at `0x02`. Costs are gross, in one fresh callee frame. The signature comparison may return true or false. Underfunded paths, malformed lengths, outer calls, refunds, transaction gas and deployment are separate.

## Call counts

Write $c$ for context bytes, $m$ for message bytes and $W$ for the number of WOTS+ chain steps across seven layers. One precompile call computes each complete SHA-256 digest. Let $q(b)=\lceil b/32\rceil$. Precompile gas is $60+12q(b)$, plus 100 for a warm STATICCALL. The precompile starts warm under [EIP-2929](https://eips.ethereum.org/EIPS/eip-2929).

| Function | Calls | Input bytes | SHA gas each at $(c,m)=(0,32)$ |
|---|---:|---:|---:|
| Pure inner hash | 1 | $50+c+m$ | 96 |
| MGF1 block | 1 | 68 | 96 |
| FORS F | 14 | 102 | 108 |
| FORS H | 168 | 118 | 108 |
| FORS T | 1 | 310 | 180 |
| WOTS+ F | $W$ | 102 | 108 |
| WOTS+ T | 7 | 646 | 312 |
| XMSS H | 63 | 118 | 108 |

Thus $N=W+255$. Grouping all calls at the four-word tariff gives a correction of $-12-12+72+7(204)=1476$ at the reference lengths. For general lengths the SHA cost $S$ and the SHA plus warm-call cost $B$ are

$$
 S=108N+1476+12(q(50+c+m)-3),\qquad B=S+100N.
$$

There is no separate internal calldata transaction fee. Precompile tariffs count original input words. The number of SHA compression blocks without prefix reuse is instead $\lceil(59+c+m)/64\rceil+2+2(245+W)+5+77$. At the reference lengths this is $576+2W$, including four blocks for the two message hashes. It reaches 7,716 at the algebraic endpoint. A native implementation reusing seed midstates would count differently.

## Exact checksum identity

Let $x_1,\ldots,x_{32}$ be the nibbles of one 128-bit layer input and $C=\sum_i(15-x_i)$. WOTS+ uses its 32 digits followed by the three hexadecimal digits of $C$, with leading zeroes. Denote the hexadecimal digit sum by $s_{16}$. Recovery of all chain ends takes

$$
w(C)=C+45-s_{16}(C)
=45+15(\lfloor C/16\rfloor+\lfloor C/256\rfloor).
$$

Indeed, if $C=256u+16v+t$, subtracting $u+v+t$ leaves $255u+15v$. The floor expression equals $15(17u+v)$. Since $0\le C\le480$, the minimum is 45 and the maximum is 510. The jump at $C=256$ skips a single layer value (285). These identities can be checked directly for all 481 checksum integers. Summing gives $315\le W\le3570$ and $570\le N\le3825$. No assumption about randomness is needed for these inequalities.

## Derivation from the shipped bytecode

[statics.py](../check/statics.py) locates the two backward branches and the first normal RETURN, checks the 20-byte steps, all suffix entry points and the 35 jump constants, and sums the instructions on the completed path. The FORS loop executes 14 times, the hypertree loop seven. Counting the suffix exit on every chain and assigning the 15 optional steps separately gives these intercepts. An intercept is an algebraic coefficient. A real signature cannot have zero steps.

| Fixed gas for $c=0,m=32$ | Compact | Wide |
|---|---:|---:|
| Instructions other than STATICCALL, including copy base charges | 55,309 | 50,899 |
| 255 warm accesses | 25,500 | 25,500 |
| 255 fixed SHA invocations | 29,016 | 29,016 |
| 231 sibling words and one message word copied | 696 | 696 |
| 34-word memory expansion | 104 | 104 |
| **Fixed total** | **110,625** | **106,215** |

Each additional step consists of a JUMPDEST (1), step byte update (9), call arguments including GAS (16), warm SHA invocation (208), then RETURNDATASIZE, SHL and AND (8). The sum is **242**. A fixed-width PUSH1 for step zero preserves the stride. Sharing the suffix adds one extra PUSH2, two swaps, a JUMP and a JUMPDEST per chain, or $18\times35\times7=4410$ gas per completed verification.

Let $A(z)=3z+\lfloor z^2/512\rfloor$ be cumulative memory gas. The first message starts at 256 and uses $50+c+m$ bytes. Other scratch stays inside 34 words. Context and message are copied separately. With $K=110625$ for Compact and $K=106215$ for Wide, the resulting cost is

$$
\begin{aligned}
G={}&K+242W+12\big(q(50+c+m)-3\big)\\
&+3\big(q(c)+q(m)-1\big)\\
&+A\big(\max(34,q(306+c+m))\big)-A(34).
\end{aligned}
$$

For the main fixture $W=1860$, giving 560,745 and 556,335. The maximum schedule adds $242(3570)=863940$ to the respective intercepts. Thus **Compact ≤ 974,565** and **Wide ≤ 970,155** at the reference lengths. The 32-byte restriction alone is insufficient if context is nonempty. The forced all-zero and all-one digest outputs confirmed endpoint prices with instrumented execution. Neither is evidence of a valid endpoint signature. Longer messages require the displayed adjustments. A caller's EIP-150 forwarding budget is a separate question.

## Positive witness and conditional lower bound

[`fresh-546`](../inputs/fresh-546.json) is a valid deterministic OpenSSL signature on a synthetic 32-byte message, selected outside the consecutive sample. All four builds accepted it on both forks. The 2,385 hash inputs are pairwise distinct. E1's independent reference and EthereumJS confirm the full input sequence.

| Layer | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| $C$ | 305 | 309 | 262 | 330 | 237 | 251 | 237 |
| $w(C)$ | 345 | 345 | 300 | 360 | 255 | 270 | 255 |

$W=2130$ and $S=259056$. Adding 238,500 warm gas yields **497,556**, which exceeds 495,999 by 1,557 before any other work. Compact measured 626,085 and Wide 621,675. The witness is a Pure signature, with no assertion that its message is an EntryPoint hash.

**Stack argument.** In a single legacy EVM verifier frame with initial stack height zero, each STATICCALL consumes six words and returns one. Across $N$ calls this loses $5N$ items. Every other instruction with positive net gain adds at most one word and costs at least two gas under these schedules. Final height is nonnegative. At least $5N$ such gains are required even if all other losses are ignored. Thus the gross cost is at least $B+10N$. On this witness the bound is **521,406**. It holds under the stated call discipline even if success flags are reused freely. [The signed rotation case](USEROPERATIONS.md) applies this argument to a separate, actual operation hash.

This obstructs an all-valid-input guarantee under that budget for a fresh direct verifier evaluating every standard digest via its own precompile call. Distinct preimages rule out lookup of an earlier identical input within this trace. The argument does not imply that every valid signature is too costly or that every verifier must issue these calls. It leaves precomputed state, alternative proofs, different verification architectures, native implementation, aggregation, alternate admission rules and other transports open.

## An idealized distribution

For independent uniform 128-bit layer inputs, the checksum multiplicity is $a_c=[z^c]\left(1+z+\dots+z^{15}\right)^{32}$. The exact seven-layer law is

$$
\Pr(W=w)=2^{-896}[y^w]\left(\sum_{c=0}^{480}a_c\, y^{w(c)}\right)^7.
$$

E1 used inclusion-exclusion $a_c=\sum_{j=0}^{\lfloor c/16\rfloor}(-1)^j {32\choose j}{c-16j+31\choose31}$ and integer packing in base $2^{897}$ for the seventh power. Coefficients total $2^{896}$ so no carry can mix them. This reproduced every integer multiplicity in [one layer](../evidence/pmf_layer.csv) and [seven layers](../evidence/pmf_seven.csv), independently of E0's convolution. There are 31 and 218 distinct step totals respectively.

| Quantity | Mean | p50 | p95 | p99 | p99.9 |
|---|---:|---:|---:|---:|---:|
| WOTS+ steps | 1,869.86 | 1,875 | 2,010 | 2,055 | 2,130 |
| SHA + warm gas | 443,446.95 | 444,516 | 472,596 | 481,956 | 497,556 |
| Compact frame | 563,131.20 | 564,375 | 597,045 | 607,935 | 626,085 |
| Wide frame | 558,721.20 | 559,965 | 592,635 | 603,525 | 621,675 |

In this model $B>495999$ has probability 0.10448% and $B+10N>495999$ has probability 3.56703%. These describe two lower bounds. The actual frame contains additional work. Fixed keys can reuse upper trees. The idealized law supplies neither independent trials for such keys nor an adversarial or wallet-admission guarantee. [Prior art](../SOURCES.md) already reports closely matching average and worst-case hash tariffs.
