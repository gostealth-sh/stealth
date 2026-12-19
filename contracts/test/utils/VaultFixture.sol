// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

import {PrivateVault} from "../../src/PrivateVault.sol";
import {Poseidon2Hash4} from "../../src/Poseidon2Hash4.sol";
import {IPoseidon2Hash4} from "../../src/interfaces/IPoseidon2Hash4.sol";
import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {IEntryPoint, PackedUserOperation} from "../../src/interfaces/IERC4337.sol";
import {MockVerifier, RecordingVerifier} from "../mocks/MockVerifier.sol";

Vm constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

uint256 constant FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

/// @dev Deploys a PrivateVault behind its proxy with a verifier that accepts every proof, so tests reach the
///      accounting directly.
library VaultFixture {
    struct Env {
        PrivateVault vault;
        MockVerifier verifier;
        address entryPoint;
        address collector;
    }

    function deploy(address admin, address entryPoint, address collector, uint256 largeExitThreshold)
        internal
        returns (Env memory e)
    {
        e.verifier = new MockVerifier();
        IPoseidon2 hasher = IPoseidon2(address(new Poseidon2Yul_BN254()));
        e.vault = proxied(implementation(e.verifier, hasher, entryPoint), largeExitThreshold, collector, admin);
        e.entryPoint = entryPoint;
        e.collector = collector;
    }

    /// @dev A vault implementation named "stealth" with a fresh four-input hasher.
    function implementation(IVerifier verifier, IPoseidon2 hasher, address entryPoint) internal returns (PrivateVault) {
        return new PrivateVault("stealth", verifier, hasher, newHasher4(), IEntryPoint(entryPoint));
    }

    function newHasher4() internal returns (IPoseidon2Hash4) {
        return IPoseidon2Hash4(address(new Poseidon2Hash4()));
    }

    /// @dev `impl` behind an ERC-1967 proxy, initialized with every role given to `admin`, and no minimum shield beyond
    ///      one wei: tests of the minimum set their own.
    function proxied(PrivateVault impl, uint256 largeExitThreshold, address collector, address admin)
        internal
        returns (PrivateVault)
    {
        bytes memory init = abi.encodeCall(
            PrivateVault.initialize, (largeExitThreshold, 140_000 ether, collector, admin, admin, admin, 0)
        );
        return PrivateVault(payable(address(new ERC1967Proxy(address(impl), init))));
    }

    /// @dev A note ciphertext of the one length the vault takes for a shield (PrivateVault.NOTE_CIPHERTEXT_LENGTH).
    function noteCiphertext() internal pure returns (bytes memory) {
        return new bytes(306);
    }

    /// @dev The public inputs `vault` gives its verifier for `t`, read by swapping in a verifier that reverts with them for
    ///      one call to `transact` (the vault has no view for them: it had to shed code, and the SDK computes them). `t`
    ///      must pass the vault's checks as a direct transaction. Nothing changes: the call reverts.
    function publicInputs(PrivateVault vault, PrivateVault.Transaction memory t)
        internal
        returns (bytes32[] memory inputs)
    {
        address verifier = address(vault.verifier());
        bytes memory code = verifier.code;
        VM.etch(verifier, address(new RecordingVerifier()).code);
        try vault.transact(t, "") {
            revert("the verifier was not called");
        } catch (bytes memory reason) {
            require(bytes4(reason) == RecordingVerifier.Inputs.selector, "reverted before the verifier");
            assembly ("memory-safe") {
                mstore(add(reason, 4), sub(mload(reason), 4))
                reason := add(reason, 4)
            }
            inputs = abi.decode(reason, (bytes32[]));
        }
        VM.etch(verifier, code);
    }

    /// @dev A BNB transaction spending three fresh nullifiers (nf, nf + 1, nf + 2) and taking `exitAmount` out of the
    ///      main pair, `gasFee` of it for gas, the rest to `recipient`. The fee pair is empty, as a BNB operation's.
    function exitTx(
        PrivateVault vault,
        uint256 nf,
        uint256 exitAmount,
        uint256 gasFee,
        address recipient,
        address caller,
        bytes memory data
    ) internal view returns (PrivateVault.Transaction memory t) {
        t.root = vault.root();
        t.nullifiers = [nf, nf + 1, nf + 2];
        t.commitments = [uint256(7), uint256(8), uint256(9), uint256(10)];
        t.exitAmount = exitAmount;
        t.ext = PrivateVault.ExtData({
            recipient: recipient,
            caller: caller,
            gasFee: gasFee,
            maxFeePerGas: 0,
            data: data,
            ciphertext0: "",
            ciphertext1: "",
            ciphertext2: "",
            ciphertext3: ""
        });
    }

    /// @dev A token transaction: `exitAmount` of `token` out of the main pair to `recipient`, and `gasFee` BNB out of
    ///      the fee pair for the operation's gas (feeAmount == gasFee, as the vault requires of a token exit).
    function tokenTx(
        PrivateVault vault,
        uint256 nf,
        address token,
        uint256 exitAmount,
        uint256 gasFee,
        address recipient,
        address caller,
        bytes memory data
    ) internal view returns (PrivateVault.Transaction memory t) {
        t = exitTx(vault, nf, exitAmount, gasFee, recipient, caller, data);
        t.exitAsset = token;
        t.feeAmount = gasFee;
    }

    /// @dev The UserOperation carrying `t`, with the given gas fields. As the SDK does, `t` binds the operation's price
    ///      as its `ext.maxFeePerGas`: `t` is updated in place, so a test that changes it and re-encodes keeps that.
    function userOp(
        PrivateVault vault,
        PrivateVault.Transaction memory t,
        uint128 verificationGas,
        uint128 callGas,
        uint256 preVerificationGas,
        uint128 gasPrice
    ) internal pure returns (PackedUserOperation memory op) {
        op.sender = address(vault);
        op.nonce = uint256(uint192(t.nullifiers[0])) << 64;
        op.callData = abi.encodeCall(PrivateVault.execute4337, (t.nullifiers[0]));
        op.accountGasLimits = bytes32(uint256(verificationGas) << 128 | callGas);
        op.preVerificationGas = preVerificationGas;
        op.gasFees = bytes32(uint256(gasPrice) << 128 | gasPrice);
        t.ext.maxFeePerGas = gasPrice;
        op.signature = abi.encode(t, bytes(""));
    }
}
