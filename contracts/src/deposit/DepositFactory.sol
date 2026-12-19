// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";

import {DepositBox} from "./DepositBox.sol";

/// @notice The vault's shield, as the factory uses it.
interface IShieldVault {
    function shield(uint256 stub, bytes calldata ciphertext) external payable returns (uint32 index);
}

/// @notice Private deposit addresses (docs/bnb/deposit-addresses.md). Each address is made for one note: whatever is
///         sent there can only become that note in the vault, for exactly its amount, or go back to the refund address.
///         Bridges and services that only deliver to an address (Relay, LI.FI) can so pay straight into the vault.
/// @dev The address is CREATE2 from this proxy, the deposit's salt and DepositBox's constant init code. `complete`
///      deploys the box there (or sweeps it, if a refund deployed it), and the box hands its balance here within the same
///      transaction: this contract holds nothing between transactions.
///
///      Behind an ERC-1967 proxy (UUPS), upgradeable, decided on 2026-11-10: whoever holds UPGRADER_ROLE can change what
///      happens to funds waiting at deposit addresses, but an upgrade must keep DepositBox's init code, so it never moves
///      an address already given out. Only an upgrader grants or revokes UPGRADER_ROLE: the admin cannot make itself one.
///      GUARDIAN_ROLE pauses completions, refunds and token sweeps: funds then wait at their addresses.
contract DepositFactory is UUPSUpgradeable, AccessControlUpgradeable, PausableUpgradeable, ReentrancyGuardTransient {
    using TransientSlot for *;

    /// @notice May replace the implementation, and grant and revoke this role.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    /// @notice May pause and unpause completions and refunds.
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @dev The box whose balance is being taken in: the only sender this contract accepts BNB from.
    bytes32 private constant PULLING = keccak256("stealth.deposit.pulling");

    /// @notice One deposit: a note's stub and ciphertext for exactly `amount`, a `fee` for whoever completes it, where
    ///         funds go back (never zero), and when they may.
    struct Deposit {
        uint256 stub;
        bytes32 ciphertextHash;
        uint256 amount;
        uint256 fee;
        address refundAddress;
        uint64 deadline;
    }

    /// @notice keccak256 of DepositBox's init code: with this proxy and a salt, it fixes every deposit address.
    bytes32 public immutable boxCodeHash;

    IShieldVault public vault;
    /// @notice The largest amount one deposit may shield.
    uint256 public maxDeposit;
    /// @notice Deposits already shielded, by salt: their note exists, and anything sent later only goes back.
    mapping(bytes32 salt => bool) public shielded;

    event Completed(address indexed box, bytes32 indexed salt, uint256 amount, uint256 fee, uint256 surplus);
    event Refunded(address indexed box, bytes32 indexed salt, address indexed to, uint256 amount);
    event MaxDepositSet(uint256 maxDeposit);
    event TokenSwept(address indexed box, bytes32 indexed salt, address indexed token, address to, uint256 amount);

    error ZeroAddress();
    error WrongCiphertext();
    error AmountOutOfRange();
    error AlreadyShielded();
    error NotEnough(uint256 received, uint256 due);
    error NotYet(uint64 deadline);
    error NothingToRefund();
    error NotABox();
    error TransferFailed(address to);
    /// @dev A deposit's refund address is zero: what reaches its address could never go back.
    error NoRefundAddress();
    error BoxCodeChanged();

    constructor() {
        boxCodeHash = keccak256(type(DepositBox).creationCode);
        _disableInitializers();
    }

    /// @param admin Sets `maxDeposit`, and grants and revokes itself and the guardian.
    /// @param upgrader May replace the implementation.
    /// @param guardian May pause.
    function initialize(address vault_, address admin, address upgrader, address guardian, uint256 maxDeposit_)
        external
        initializer
    {
        if (vault_ == address(0) || admin == address(0) || upgrader == address(0) || guardian == address(0)) {
            revert ZeroAddress();
        }
        __AccessControl_init();
        __Pausable_init();
        vault = IShieldVault(vault_);
        maxDeposit = maxDeposit_;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, upgrader);
        _grantRole(GUARDIAN_ROLE, guardian);
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
        emit MaxDepositSet(maxDeposit_);
    }

    // ------------------------------------------------------------------
    // Addresses
    // ------------------------------------------------------------------

    function saltOf(Deposit calldata d) public pure returns (bytes32) {
        return keccak256(abi.encode(d));
    }

    /// @notice Where to send the funds for `d`. Refused for a deposit with no refund address (zero).
    function addressOf(Deposit calldata d) external view returns (address) {
        _checkRefundAddress(d);
        return Create2.computeAddress(saltOf(d), boxCodeHash);
    }

    // ------------------------------------------------------------------
    // Completion and refund
    // ------------------------------------------------------------------

    /// @notice Shields exactly `d.amount` for `d`'s note, pays `d.fee` to the caller and sends anything above
    ///         `amount + fee` to the refund address. Anyone may call it. Reverts, leaving the funds where they are, while
    ///         less than `amount + fee` has arrived or while the vault's entries are paused, and for a deposit with no
    ///         refund address (zero). A refund address that refuses the surplus does not stop the completion: the surplus
    ///         goes back to the box and waits for `refund`.
    function complete(Deposit calldata d, bytes calldata ciphertext)
        external
        nonReentrant
        whenNotPaused
        returns (address box)
    {
        _checkRefundAddress(d);
        if (keccak256(ciphertext) != d.ciphertextHash) revert WrongCiphertext();
        if (d.amount == 0 || d.amount > maxDeposit) revert AmountOutOfRange();
        bytes32 salt = saltOf(d);
        if (shielded[salt]) revert AlreadyShielded();
        uint256 received;
        (box, received) = _pull(salt);
        uint256 due = d.amount + d.fee;
        if (received < due) revert NotEnough(received, due);

        shielded[salt] = true;
        vault.shield{value: d.amount}(d.stub, ciphertext);
        _send(msg.sender, d.fee);
        uint256 surplus = received - due;
        if (!_trySend(d.refundAddress, surplus)) _send(box, surplus);
        emit Completed(box, salt, d.amount, d.fee, surplus);
    }

    /// @notice Sends everything at `d`'s address to its refund address: after the deadline while the deposit is not
    ///         shielded, at any time once it is (anything sent later cannot become the same note again). Anyone may call
    ///         it. Refused for a deposit with no refund address (zero).
    function refund(Deposit calldata d) external nonReentrant whenNotPaused returns (address box, uint256 amount) {
        _checkRefundAddress(d);
        bytes32 salt = saltOf(d);
        if (!shielded[salt] && block.timestamp <= d.deadline) revert NotYet(d.deadline);
        (box, amount) = _pull(salt);
        if (amount == 0) revert NothingToRefund();
        _send(d.refundAddress, amount);
        emit Refunded(box, salt, d.refundAddress, amount);
    }

    /// @notice Sends all of `token` at `d`'s address to its refund address: an ERC-20 a bridge delivered there by
    ///         mistake, which the deposit can never shield. Anyone may call it, at any time. Refused for a deposit with
    ///         no refund address (zero). A box not yet deployed is deployed, and any BNB it held goes back into it,
    ///         where it waits for `complete` or `refund` as before.
    /// @return amount What the box held.
    function sweepToken(Deposit calldata d, address token)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amount)
    {
        _checkRefundAddress(d);
        bytes32 salt = saltOf(d);
        address box = Create2.computeAddress(salt, boxCodeHash);
        if (box.code.length == 0) {
            uint256 received;
            (box, received) = _pull(salt);
            _send(box, received);
        }
        amount = DepositBox(payable(box)).sweepToken(token, d.refundAddress);
        if (amount == 0) revert NothingToRefund();
        emit TokenSwept(box, salt, token, d.refundAddress, amount);
    }

    /// @dev Only the box being pulled may send BNB here.
    receive() external payable {
        if (msg.sender != PULLING.asAddress().tload()) revert NotABox();
    }

    /// @dev Deploys the box at `salt`'s address (its constructor hands its balance here) or, once deployed, sweeps it;
    ///      returns what arrived.
    function _pull(bytes32 salt) private returns (address box, uint256 received) {
        box = Create2.computeAddress(salt, boxCodeHash);
        uint256 before = address(this).balance;
        PULLING.asAddress().tstore(box);
        if (box.code.length == 0) Create2.deploy(0, salt, type(DepositBox).creationCode);
        else DepositBox(payable(box)).sweep();
        PULLING.asAddress().tstore(address(0));
        received = address(this).balance - before;
    }

    function _send(address to, uint256 amount) private {
        if (!_trySend(to, amount)) revert TransferFailed(to);
    }

    /// @dev Sends `amount` to `to`; false if `to` refuses it.
    function _trySend(address to, uint256 amount) private returns (bool ok) {
        if (amount == 0) return true;
        (ok,) = to.call{value: amount}("");
    }

    /// @dev Every deposit names a refund address: sending there is the only way out for its surplus, for what arrives
    ///      after its note or after its deadline, and for a stray token, and sending to zero would burn them.
    function _checkRefundAddress(Deposit calldata d) private pure {
        if (d.refundAddress == address(0)) revert NoRefundAddress();
    }

    // ------------------------------------------------------------------
    // Admin
    // ------------------------------------------------------------------

    function setMaxDeposit(uint256 maxDeposit_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        maxDeposit = maxDeposit_;
        emit MaxDepositSet(maxDeposit_);
    }

    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(GUARDIAN_ROLE) {
        _unpause();
    }

    /// @dev The new implementation must make the same boxes: one built with another DepositBox, or other compiler
    ///      settings, would move every deposit address and strand what was sent to the old ones. The vault lives in the
    ///      proxy's storage, which an upgrade keeps.
    function _authorizeUpgrade(address implementation) internal view override onlyRole(UPGRADER_ROLE) {
        if (DepositFactory(payable(implementation)).boxCodeHash() != boxCodeHash) revert BoxCodeChanged();
    }
}
