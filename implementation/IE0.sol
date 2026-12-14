// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
/// Implemented by the runtime emitted by assemble.py. A revert gives no signature verdict.
interface IE0 {
    error Sha256PrecompileFailed();
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external view returns (bool);
}
