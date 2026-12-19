// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {PrivateVault} from "../PrivateVault.sol";

/// @notice The signature check of `registerFor`, outside the vault for its code size (docs/bnb/trading-terminal.md).
library RegistrationLib {
    bytes32 private constant REGISTER_TYPEHASH =
        keccak256("Register(address owner,uint256 opk,bytes32 viewKey,uint256 nonce,uint256 deadline)");

    /// @notice Spends `owner`'s nonce on an EIP-712 signature (EOA or ERC-1271) of these keys, or reverts.
    function check(
        mapping(address => uint256) storage nonces,
        bytes32 domainSeparator,
        address owner,
        uint256 opk,
        bytes32 viewKey,
        uint256 deadline,
        bytes calldata signature
    ) external {
        if (block.timestamp > deadline) revert PrivateVault.SignatureExpired();
        bytes32 digest = MessageHashUtils.toTypedDataHash(
            domainSeparator, keccak256(abi.encode(REGISTER_TYPEHASH, owner, opk, viewKey, nonces[owner]++, deadline))
        );
        if (!SignatureChecker.isValidSignatureNow(owner, digest, signature)) revert PrivateVault.InvalidSignature();
    }
}
