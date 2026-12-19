// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Copies of the ERC-4337 v0.8 types we need (eth-infinitism/account-abstraction), with this repository's pragma. The
// ABI is identical to the originals.

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits; // verificationGasLimit (high 128 bits) | callGasLimit (low 128 bits)
    uint256 preVerificationGas;
    bytes32 gasFees; // maxPriorityFeePerGas (high 128 bits) | maxFeePerGas (low 128 bits)
    bytes paymasterAndData;
    bytes signature;
}

interface IAccount {
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
}

interface IEntryPoint {
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function depositTo(address account) external payable;
    function addStake(uint32 unstakeDelaySec) external payable;
    function balanceOf(address account) external view returns (uint256);
    function withdrawTo(address payable withdrawAddress, uint256 withdrawAmount) external;
    function getNonce(address sender, uint192 key) external view returns (uint256 nonce);
}
