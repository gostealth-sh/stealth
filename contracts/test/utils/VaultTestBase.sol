// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {PrivateVault} from "../../src/PrivateVault.sol";
import {IEntryPoint, PackedUserOperation} from "../../src/interfaces/IERC4337.sol";
import {MockVerifier} from "../mocks/MockVerifier.sol";
import {VaultFixture} from "./VaultFixture.sol";

/// @dev A recipient that refuses HYPE until told to accept it.
contract RefusingRecipient {
    bool public accepting;

    function setAccepting(bool accepting_) external {
        accepting = accepting_;
    }

    receive() external payable {
        require(accepting, "refused");
    }
}

/// @dev A recipient that burns every bit of gas it is given.
contract GasBurner {
    receive() external payable {
        while (true) {}
    }
}

/// @dev A recipient that calls back into the vault while it is being paid. `careful` wraps every call in try/catch
///      and counts the refusals, so the payment itself still lands; otherwise the first call's revert refuses it.
contract ReenteringRecipient {
    PrivateVault immutable vault;
    bool public careful;
    uint256 public refused;
    /// @dev Refusals by ReentrancyGuardReentrantCall.
    uint256 public guardHits;
    uint256 public attempts;
    uint256 public pendingExitId;
    PrivateVault.Transaction internal spend;

    constructor(PrivateVault vault_) {
        vault = vault_;
    }

    function arm(bool careful_, uint256 exitId, PrivateVault.Transaction calldata t) external {
        careful = careful_;
        pendingExitId = exitId;
        spend = t;
    }

    function _refused(bytes memory reason) internal {
        ++refused;
        if (bytes4(reason) == ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector) ++guardHits;
    }

    receive() external payable {
        if (attempts != 0) return; // reenter once
        ++attempts;
        if (!careful) {
            vault.releaseExit(pendingExitId);
            return;
        }
        try vault.transact(spend, "") {}
        catch (bytes memory reason) {
            _refused(reason);
        }
        try vault.releaseExit(pendingExitId) {}
        catch (bytes memory reason) {
            _refused(reason);
        }
        try vault.sweepFees() {}
        catch (bytes memory reason) {
            _refused(reason);
        }
        try vault.shield{value: 1}(1, VaultFixture.noteCiphertext()) {}
        catch (bytes memory reason) {
            _refused(reason);
        }
    }
}

/// @dev The vault behind its proxy with a verifier that accepts every proof, the real ERC-4337 EntryPoint v0.8, and a
///      first note of 100 BNB. Every role belongs to this test contract.
abstract contract VaultTestBase is Test {
    uint256 constant THRESHOLD = 10 ether;
    uint128 constant VERIFICATION_GAS = 2_000_000;
    uint128 constant CALL_GAS = 200_000;
    uint256 constant PRE_VERIFICATION_GAS = 50_000;
    uint128 constant GAS_PRICE = 1 gwei;
    /// @dev What the EntryPoint takes as prefund for an operation with the gas fields above.
    uint256 constant MAX_COST = (uint256(VERIFICATION_GAS) + CALL_GAS + PRE_VERIFICATION_GAS) * GAS_PRICE;
    uint256 constant GAS_FEE = 0.003 ether;
    uint256 constant FIRST_NOTE = 100 ether;
    /// @dev The swap state's slot in the vault's storage (VaultStorageLayout.t.sol).
    uint256 constant SWAP_STATE_SLOT = 67;

    /// @dev The EntryPoint's errors, to match its reverts exactly.
    error FailedOp(uint256 opIndex, string reason);
    error FailedOpWithRevert(uint256 opIndex, string reason, bytes inner);

    event UserOperationEvent(
        bytes32 indexed userOpHash,
        address indexed sender,
        address indexed paymaster,
        uint256 nonce,
        bool success,
        uint256 actualGasCost,
        uint256 actualGasUsed
    );

    IEntryPoint entryPoint;
    PrivateVault vault;
    MockVerifier verifier;
    address collector = makeAddr("collector");
    address bob = makeAddr("bob");
    address alice = makeAddr("alice");
    address relayer = makeAddr("relayer");
    address bundler = makeAddr("bundler");
    address payable beneficiary = payable(makeAddr("beneficiary"));

    function setUp() public virtual {
        entryPoint = IEntryPoint(deployCode("out/EntryPoint.sol/EntryPoint.json"));
        VaultFixture.Env memory env = VaultFixture.deploy(address(this), address(entryPoint), collector, THRESHOLD);
        vault = env.vault;
        verifier = env.verifier;
        // The gas fee's ceiling has no default: an upgrade sets it in its own call, as this does for a fresh vault.
        vault.setSwapLimits(100 ether, 0.05 ether);
        vm.deal(address(this), 1_000 ether);
        _shield(FIRST_NOTE);
    }

    // --------------------------------------------------------------
    // Builders
    // --------------------------------------------------------------

    function _shield(uint256 amount) internal returns (uint32) {
        return vault.shield{value: amount}(123, VaultFixture.noteCiphertext());
    }

    /// @dev A transaction submitted straight to the vault by anyone.
    function _directTx(uint256 nf, uint256 exitAmount, uint256 gasFee, address recipient)
        internal
        view
        returns (PrivateVault.Transaction memory)
    {
        return VaultFixture.exitTx(vault, nf, exitAmount, gasFee, recipient, address(0), "");
    }

    /// @dev A transaction for the ERC-4337 path: the vault is its caller, and execution gets at least CALL_GAS.
    function _aaTx(uint256 nf, uint256 exitAmount, uint256 gasFee, address recipient)
        internal
        view
        returns (PrivateVault.Transaction memory)
    {
        return VaultFixture.exitTx(
            vault, nf, exitAmount, gasFee, recipient, address(vault), abi.encode(uint256(CALL_GAS))
        );
    }

    function _op(PrivateVault.Transaction memory t) internal view returns (PackedUserOperation memory) {
        return VaultFixture.userOp(vault, t, VERIFICATION_GAS, CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
    }

    function _gasLimits(uint256 verificationGas, uint256 callGas) internal pure returns (bytes32) {
        return bytes32(verificationGas << 128 | callGas);
    }

    function _gasFees(uint256 price) internal pure returns (bytes32) {
        return bytes32(price << 128 | price);
    }

    /// @dev Prices `op` at `price` and binds that price in `t` as its `ext.maxFeePerGas`, as the SDK does.
    function _priced(PackedUserOperation memory op, PrivateVault.Transaction memory t, uint256 price) internal pure {
        op.gasFees = _gasFees(price);
        t.ext.maxFeePerGas = price;
        _resign(op, t);
    }

    /// @dev Re-encodes `t` into `op` after a change to the transaction.
    function _resign(PackedUserOperation memory op, PrivateVault.Transaction memory t) internal pure {
        op.signature = abi.encode(t, bytes(""));
    }

    // --------------------------------------------------------------
    // Bundles
    // --------------------------------------------------------------

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _handle(PackedUserOperation memory a, PackedUserOperation memory b) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = a;
        ops[1] = b;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    /// @dev The EntryPoint's refusal of operation 0 because the vault's validation reverted with `inner`.
    function _expectValidationRevert(bytes memory inner) internal {
        vm.expectRevert(abi.encodeWithSelector(FailedOpWithRevert.selector, 0, "AA23 reverted", inner));
    }

    function _expectValidationRevert(bytes4 selector) internal {
        _expectValidationRevert(abi.encodeWithSelector(selector));
    }

    // --------------------------------------------------------------
    // Checks
    // --------------------------------------------------------------

    /// @dev The gas fee's ceiling the vault applies now.
    function _maxGasFee() internal view returns (uint256 m) {
        (,,,, m) = vault.swapState();
    }

    /// @dev Every wei the vault holds is backing a note, reserved for an exit or a swap, or a fee waiting for the
    ///      collector. What the EntryPoint holds as the deposit is apart from this.
    function _assertAccounting() internal view {
        (,,, uint256 pendingSwaps,) = vault.swapState();
        assertEq(
            address(vault).balance,
            vault.totalBacking() + vault.pendingExitTotal() + pendingSwaps + vault.feesAccrued(),
            "balance == backing + pending exits + pending swaps + fees"
        );
    }

    /// @dev Whether the guardian's stop on an exit still runs.
    function _stopped(uint256 exitId) internal view returns (bool) {
        return block.timestamp < _exit(exitId).stoppedUntil;
    }

    function _exit(uint256 exitId) internal view returns (PrivateVault.Exit memory e) {
        (e.amount, e.payableAt, e.stoppedUntil, e.recipient, e.asset) = vault.exits(exitId);
    }

    /// @dev What the recipient of an exit taking `exitAmount` out of the notes, `gasFee` of it for gas, receives.
    function _net(uint256 exitAmount, uint256 gasFee) internal view returns (uint256 net) {
        (, net) = vault.exitFeeOf(exitAmount - gasFee);
    }

    function _fee(uint256 exitAmount, uint256 gasFee) internal view returns (uint256 fee) {
        (fee,) = vault.exitFeeOf(exitAmount - gasFee);
    }

    function _denied(address account, bytes32 role) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, account, role);
    }
}
