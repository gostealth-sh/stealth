// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {PrivateVault} from "../src/PrivateVault.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {FIELD, VaultFixture} from "./utils/VaultFixture.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";

/// @dev A verifier that refuses, by reverting, any call whose last two public inputs are not the EIP-712 digest of the
///      first twelve under the vault's own domain (its name and version, `block.chainid`, the vault's address),
///      computed here independently of the vault's code. Otherwise it answers `answer`.
contract DigestCheckingVerifier is IVerifier {
    bytes32 constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 constant SPEND_TYPEHASH = keccak256("Spend(bytes32 transaction)");

    PrivateVault internal immutable vault;
    bool internal immutable answer;

    error NotFourteenInputs(uint256 length);
    error DigestNotTheVaults(bytes32 hi, bytes32 lo, bytes32 digest);

    constructor(PrivateVault vault_, bool answer_) {
        vault = vault_;
        answer = answer_;
    }

    function verify(bytes calldata, bytes32[] calldata inputs) external view returns (bool) {
        if (inputs.length != 14) revert NotFourteenInputs(inputs.length);
        (, string memory name, string memory version,,,,) = vault.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(vault)
            )
        );
        bytes32[12] memory values;
        for (uint256 i; i < 12; ++i) {
            values[i] = inputs[i];
        }
        bytes32 transaction = keccak256(abi.encode(values));
        bytes32 digest =
            keccak256(abi.encodePacked(hex"1901", domain, keccak256(abi.encode(SPEND_TYPEHASH, transaction))));
        if (inputs[12] != digest >> 128 || inputs[13] != bytes32(uint256(uint128(uint256(digest))))) {
            revert DigestNotTheVaults(inputs[12], inputs[13], digest);
        }
        return answer;
    }
}

/// @notice The vault never reaches `verifier.verify` with a digest it did not compute itself. The transact circuit checks
///         the owner's signature over the digest in its last two public inputs and does not compute that digest: alone,
///         it accepts a signature forged from the wallet's public key over a digest the forger cannot steer to a chosen
///         transaction but the circuit does not bind. Spend authorization holds only because the vault computes the
///         digest from the transaction it verifies (`_publicInputs`), under its own domain (security review of
///         2026-12-03, R6). This holds the vault to that on every entry point that verifies a proof: `transact` and
///         `validateUserOp`, for a private send, a HYPE exit, a token exit, a buy and a sale, and a proof the verifier
///         refuses (the ERC-4337 path that returns SIG_VALIDATION_FAILED). Each test expects exactly one call to the
///         verifier, with exactly the inputs the transaction implies, and the verifier itself refuses any call whose
///         digest is not the vault's, computed here independently of the vault's code.
contract VaultDigestAllEntryPointsTest is VaultSwapBase {
    uint256 constant NF = 5;
    uint256 constant TOKEN_NOTE = 1_000 ether;

    function setUp() public override {
        super.setUp();
        vm.etch(address(verifier), address(new DigestCheckingVerifier(vault, true)).code);
    }

    /// @dev The public inputs the vault must give the verifier for `t`.
    function _expected(PrivateVault.Transaction memory t) internal view returns (bytes32[] memory inputs) {
        inputs = new bytes32[](14);
        inputs[0] = bytes32(t.root);
        for (uint256 i; i < 3; ++i) {
            inputs[1 + i] = bytes32(t.nullifiers[i]);
        }
        for (uint256 i; i < 4; ++i) {
            inputs[4 + i] = bytes32(t.commitments[i]);
        }
        inputs[8] = bytes32(t.exitAmount);
        inputs[9] = bytes32(uint256(uint160(t.exitAsset)));
        inputs[10] = bytes32(t.feeAmount);
        inputs[11] = bytes32(uint256(keccak256(abi.encode(t.ext))) % FIELD);
        (, string memory name, string memory version,,,,) = vault.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                block.chainid,
                address(vault)
            )
        );
        bytes32[12] memory values;
        for (uint256 i; i < 12; ++i) {
            values[i] = inputs[i];
        }
        bytes32 digest = keccak256(
            abi.encodePacked(
                hex"1901",
                domain,
                keccak256(abi.encode(keccak256("Spend(bytes32 transaction)"), keccak256(abi.encode(values))))
            )
        );
        inputs[12] = digest >> 128;
        inputs[13] = bytes32(uint256(uint128(uint256(digest))));
    }

    /// @dev Exactly one call to the verifier, and it carries exactly `t`'s inputs.
    function _expectVerify(PrivateVault.Transaction memory t) internal {
        vm.expectCall(address(verifier), abi.encodeWithSelector(IVerifier.verify.selector), 1);
        vm.expectCall(address(verifier), abi.encodeCall(IVerifier.verify, (bytes(""), _expected(t))), 1);
    }

    // ---------------------------------------------------------------- transact

    function test_directPrivateSend() public {
        PrivateVault.Transaction memory t = _directTx(NF, 0, 0, address(0));
        _expectVerify(t);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_directHypeExit() public {
        PrivateVault.Transaction memory t = _directTx(NF, 1 ether, 0, bob);
        _expectVerify(t);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_directTokenExit() public {
        _listAndShield(token, TOKEN_NOTE);
        PrivateVault.Transaction memory t =
            VaultFixture.tokenTx(vault, NF, address(token), 3 ether, 0, bob, address(0), "");
        _expectVerify(t);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_directBuy() public {
        PrivateVault.Transaction memory t = _direct(_buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1)));
        _expectVerify(t);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_directSell() public {
        _listAndShield(token, TOKEN_NOTE);
        PrivateVault.Transaction memory t =
            _direct(_sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1)));
        _expectVerify(t);
        vault.transact(t, "");
        assertTrue(vault.nullifierSpent(NF));
    }

    // ---------------------------------------------------------------- ERC-4337

    function test_erc4337PrivateSend() public {
        PrivateVault.Transaction memory t = _aaTx(NF, GAS_FEE, GAS_FEE, address(0));
        PackedUserOperation memory op = _op(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_erc4337HypeExit() public {
        PrivateVault.Transaction memory t = _aaTx(NF, 1 ether, GAS_FEE, bob);
        PackedUserOperation memory op = _op(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_erc4337TokenExit() public {
        _listAndShield(token, TOKEN_NOTE);
        PrivateVault.Transaction memory t = VaultFixture.tokenTx(
            vault, NF, address(token), 2 ether, GAS_FEE, bob, address(vault), abi.encode(uint256(CALL_GAS))
        );
        PackedUserOperation memory op = _op(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_erc4337Buy() public {
        PrivateVault.Transaction memory t = _buyTx(NF, 1 ether, SWAP_GAS_FEE, _order(address(token), 1));
        PackedUserOperation memory op = _swapOp(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF));
    }

    function test_erc4337Sell() public {
        _listAndShield(token, TOKEN_NOTE);
        PrivateVault.Transaction memory t = _sellTx(NF, address(token), 100 ether, SWAP_GAS_FEE, _order(address(0), 1));
        PackedUserOperation memory op = _swapOp(t);
        _expectVerify(t);
        _handle(op);
        assertTrue(vault.nullifierSpent(NF));
    }

    /// @notice The soft path: a proof the verifier refuses is reported as SIG_VALIDATION_FAILED, after one call with the
    ///         vault's own inputs.
    function test_erc4337RefusedProof() public {
        vm.etch(address(verifier), address(new DigestCheckingVerifier(vault, false)).code);
        PrivateVault.Transaction memory t = _aaTx(NF, 1 ether, GAS_FEE, bob);
        PackedUserOperation memory op = _op(t);
        _expectVerify(t);
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 1, "SIG_VALIDATION_FAILED");
        assertFalse(vault.nullifierSpent(NF));
    }

    /// @notice Control: the checking verifier does refuse a digest the vault did not compute (here, for another chain).
    function test_checkerRefusesAnotherDigest() public {
        PrivateVault.Transaction memory t = _directTx(NF, 0, 0, address(0));
        bytes32[] memory inputs = _expected(t);
        assertTrue(IVerifier(address(verifier)).verify("", inputs));
        vm.chainId(block.chainid + 1);
        vm.expectRevert();
        IVerifier(address(verifier)).verify("", inputs);
    }

    /// @notice A direct private send with any nullifiers, commitments and recipient: the digest is always the vault's.
    function testFuzz_directDigestIsTheVaults(uint256 nf, uint256[4] memory cm, address recipient, uint64 chainId)
        public
    {
        nf = bound(nf, 1, FIELD - 3);
        // The vault as recipient is a swap, which needs an exit: not a private send.
        vm.assume(recipient != address(vault));
        for (uint256 i; i < 4; ++i) {
            cm[i] = bound(cm[i], 0, FIELD - 1);
        }
        vm.chainId(bound(chainId, 1, type(uint64).max));
        PrivateVault.Transaction memory t = _directTx(nf, 0, 0, recipient);
        t.commitments = cm;
        _expectVerify(t);
        vault.transact(t, "");
    }
}
