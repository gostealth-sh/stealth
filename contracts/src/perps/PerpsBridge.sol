// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {
    AccessControlEnumerableUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/extensions/AccessControlEnumerableUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";

import {NoteHash} from "../libraries/NoteHash.sol";
import {PerpsBox} from "./PerpsBox.sol";

/// @notice The vault as the bridge uses it: its two shields, which anyone may call for any stub, its token listing and
///         its switch for every entry. An interface rather than PrivateVault itself, which would put the bridge in the
///         vault's compilation unit.
interface IPerpsVault {
    function shield(uint256 stub, bytes calldata ciphertext) external payable returns (uint32 index);
    function shieldToken(address token, uint256 amount, uint256 stub, bytes calldata ciphertext)
        external
        returns (uint32 index);
    function tokenConfig(address token)
        external
        view
        returns (bool listed, bool entriesPaused, uint256 threshold, uint256 windowCap, uint256 minShield);
    function entriesPaused() external view returns (bool);
    function minShield() external view returns (uint256);
}

/// @notice Moves value between the private vault and a Hyperliquid perps account through Relay
///         (docs/bnb/perps-service.md). Every transfer has an address of its own, made for it, and what
///         arrives there can only do what the transfer says:
///         - an **Out** box funds a perps account, in native BNB only: Relay takes BNB and delivers USDC on Hyperliquid.
///           The vault pays it as an exit, with the exit's fee, thresholds and window caps. `send` makes the one Relay
///           call the box was made for, with the box's amount as its value, which delivers to the perps account; what
///           the call does not spend, and the whole box after its deadline (`refund`), becomes a note again;
///         - an **In** box takes a withdrawal from Hyperliquid: `complete` shields what arrived as one note.
///         Anyone may call `send`, `refund` and `complete`. Each closes its box, and only a closing pays its caller the
///         fee the box names, in the box's asset: one fee per box. What a closing would shield below the vault's minimum
///         shield for the asset stays in the box, and becomes no note: the closing still pays its fee.
///
///         Whatever else reaches a box, and whatever reaches it after it closed, becomes a note too whenever the vault
///         takes the asset (`shieldOut`, `shieldIn`, no fee): a Relay refund in another asset, a late delivery, a stray
///         exit, and an In box's own asset too little to pay its fee once the box may close on whatever arrived. It is
///         shielded for the box's own stub with the box's own ciphertext, which therefore names no amount and no asset:
///         the vault's events give both, and the circuit's nullifier binds the commitment and the leaf, so several
///         notes on one stub are each spendable once. Only an asset the vault does not list goes to the box's owner,
///         the perps address (`sweepOut`, `sweepIn`); a listed one only by the owner's own call, long after the
///         deadline, while the vault refuses its note, or while the box holds less of it than the vault's minimum
///         shield.
///
///         A box names its owner only as `ownerHash = keccak256(abi.encode(owner, ownerSalt))`: nothing on chain ties
///         a box, or the note its closing makes, to the perps address until a sweep reveals `owner` and `ownerSalt`.
///         The wallet derives `ownerSalt` from the user's perps key, so it can always recover it
///         (docs/bnb/perps-service.md).
/// @dev A box address is CREATE2 from this proxy, the transfer's salt and PerpsBox's constant init code. The box is
///      deployed when it is first acted on and hands its balance here in the same transaction: this contract holds
///      nothing between transactions, and measures its own balances rather than believe a target, a token or a box.
///
///      Behind an ERC-1967 proxy (UUPS), upgradeable, decided on 2026-11-27: the upgrader can fix a bug in place, and can
///      also change what happens to funds waiting in boxes. The vault and PerpsBox's init code are immutables of
///      the implementation, and an upgrade must keep the vault and the box code; the targets and the closed boxes live
///      in the proxy, in an ERC-7201 namespace. Three roles, none of which can be left without a holder:
///      - UPGRADER_ROLE replaces the implementation. Only an upgrader grants or revokes it: the admin cannot make
///        itself one;
///      - DEFAULT_ADMIN_ROLE lists the Relay contracts a box may call, sends on what reaches this contract itself
///        rather than a box (`rescue`), and grants and revokes the guardian and itself;
///      - GUARDIAN_ROLE pauses every entry point that moves funds: funds then wait in their boxes. While paused, an
///        upgrade carries no call.
contract PerpsBridge is
    UUPSUpgradeable,
    AccessControlEnumerableUpgradeable,
    PausableUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;
    using TransientSlot for *;

    /// @notice May replace the implementation, and grant and revoke this role.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    /// @notice May pause and unpause.
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice After a box's deadline plus this, it may close on whatever arrived; before, only on its full amount. So
    ///         dust cannot close a box before its real funds land: an exit the vault holds LARGE_EXIT_DELAY (24 hours)
    ///         arrives well within it.
    uint256 public constant LATE_GRACE = 3 days;
    /// @notice After a box's deadline plus this, its owner may take an asset the vault lists out of it, while the vault
    ///         refuses its note: the vault's entries closed, for every asset or for that token, a stub outside the
    ///         field, or less of the asset in the box than the vault's minimum shield for it. The way out of a box the
    ///         vault refuses for good. The vault cannot say whether a refusal is for good, and keeps a token that delivers
    ///         less than it says open to entries it always refuses: closing that token's entries, which the vault's
    ///         guardian can, opens the way.
    uint256 public constant ABANDON_AFTER = 30 days;
    /// @notice The furthest ahead a box's deadline may lie when the bridge names its address. Only LATE_GRACE after
    ///         its deadline does a box close on whatever arrived, whatever became of its target: a far deadline would
    ///         keep its funds waiting that long. The app's boxes last 20 minutes (Out) and 2 hours (In).
    uint256 public constant MAX_TERM = 30 days;
    /// @notice A note holds less than 2^120 base units (PrivateVault.MAX_AMOUNT): a box is made only for less.
    uint256 public constant MAX_AMOUNT = 1 << 120;

    /// @dev Salt domains, so an Out and an In can never share an address.
    bytes32 private constant OUT = keccak256("stealth.perps.out");
    bytes32 private constant IN = keccak256("stealth.perps.in");
    /// @dev The box being pulled: the only sender this contract takes BNB from.
    bytes32 private constant PULLING = keccak256("stealth.perps.pulling");

    /// @notice Funding a perps account: `amount` of BNB spent by one exact call to `target`.
    struct Out {
        address asset; // address(0), native BNB: the only asset a box sends
        uint256 amount; // the most the call may spend
        uint256 fee; // to whoever closes the box, in `asset`
        address target; // a listed Relay contract
        bytes32 callHash; // keccak256 of the call's calldata
        uint64 deadline; // the last second `send` may run; after it, only `refund`
        uint256 refundStub; // the note that what the call left, a refund, or anything else arriving becomes
        bytes32 refundCiphertextHash; // keccak256 of that note's ciphertext, which names no amount and no asset
        bytes32 ownerHash; // keccak256(abi.encode(owner, ownerSalt)), owner the perps address: see `sweepOut`
    }

    /// @notice A withdrawal back into the vault: what arrives becomes one note, and anything else that arrives, more.
    struct In {
        address asset; // the asset expected: address(0) for BNB, or a token the vault lists
        uint256 minAmount; // the box completes once this much plus the fee arrived...
        uint256 fee; // to whoever completes it, in `asset`
        uint64 deadline; // ...or, LATE_GRACE after this, on whatever arrived above the fee
        uint256 stub; // the note it becomes
        bytes32 ciphertextHash; // keccak256 of that note's ciphertext, which names no amount and no asset
        bytes32 ownerHash; // keccak256(abi.encode(owner, ownerSalt)), owner the perps address: see `sweepIn`
    }

    /// @custom:storage-location erc7201:stealth.storage.PerpsBridge
    struct BridgeStorage {
        mapping(address target => bool) targets;
        mapping(bytes32 salt => bool) closed;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("stealth.storage.PerpsBridge")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant BRIDGE_STORAGE = 0x67fce5bfdcd1f1e6a5913c9e12e77fb046765c7e5a6f83cd0906637f8d6a0d00;

    IPerpsVault public immutable vault;
    /// @notice keccak256 of PerpsBox's init code: with this proxy and a salt, it fixes every box address.
    bytes32 public immutable boxCodeHash;

    event Sent(
        address indexed box, bytes32 indexed salt, address indexed target, uint256 spent, uint256 fee, uint256 back
    );
    event Refunded(address indexed box, bytes32 indexed salt, uint256 fee, uint256 back);
    event Completed(address indexed box, bytes32 indexed salt, uint256 amount, uint256 fee);
    /// @notice `amount` of `asset` at `box`, outside its closing, became a note for the box's stub.
    event LateShielded(address indexed box, bytes32 indexed salt, address indexed asset, uint256 amount);
    event Swept(address indexed box, address indexed asset, address indexed to, uint256 amount);
    event Rescued(address indexed asset, address indexed to, uint256 amount);
    event TargetSet(address indexed target, bool listed);

    error ZeroAddress();
    error BadTarget(address target);
    error TargetNotListed(address target);
    error AssetNotListed(address asset);
    /// @dev An Out box sends native BNB and nothing else.
    error NotNative(address asset);
    error NotAFieldElement();
    error BadAmount();
    error WrongCall();
    error WrongCiphertext();
    error Expired(uint64 deadline);
    /// @dev The deadline lies more than MAX_TERM ahead.
    error TooFar(uint64 deadline);
    error NotYet(uint64 deadline);
    error Closed();
    /// @dev The box's own asset waits for the box's closing; at an In box, from LATE_GRACE after its deadline, only
    ///      what is more than its fee.
    error NotClosed();
    /// @dev The vault lists the asset: it becomes a note, and goes to the owner only by the owner's call, while the
    ///      vault refuses it.
    error Listed(address asset);
    error NotOwner();
    /// @dev `owner` and `ownerSalt` do not hash to the box's `ownerHash`.
    error WrongOwner();
    /// @dev A box with an `ownerHash` of zero.
    error NoOwner();
    /// @dev Less than `due` arrived; for a completion, `due` may be the fee, and more than it must arrive.
    error NotEnough(uint256 received, uint256 due);
    error NothingThere();
    error CallFailed(bytes reason);
    /// @dev The call took more than the box's amount, or left more than there was before it.
    error BadSpend(uint256 before, uint256 afterCall, uint256 amount);
    /// @dev The call took nothing: it did no work, so it earns no fee and the box stays for its refund.
    error NothingSpent();
    error UnexpectedSender();
    error TransferFailed(address to);
    error LastHolder(bytes32 role);
    error BoxCodeChanged();
    /// @dev While paused, an upgrade carries no call.
    error CallWhilePaused();
    error OtherVault();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(IPerpsVault vault_) {
        if (address(vault_) == address(0)) revert ZeroAddress();
        vault = vault_;
        boxCodeHash = keccak256(type(PerpsBox).creationCode);
        _disableInitializers();
    }

    /// @notice Grants the three roles and lists the targets, once, through the proxy. The deployer needs no role.
    function initialize(address admin, address upgrader, address guardian, address[] calldata targets_)
        external
        initializer
    {
        if (admin == address(0) || upgrader == address(0) || guardian == address(0)) revert ZeroAddress();
        __AccessControlEnumerable_init();
        __Pausable_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, upgrader);
        _grantRole(GUARDIAN_ROLE, guardian);
        // Only an upgrader names another: the admin, who lists targets, cannot make itself one and replace the code.
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
        for (uint256 k; k < targets_.length; ++k) {
            _setTarget(targets_[k], true);
        }
    }

    // ------------------------------------------------------------------
    // Addresses
    // ------------------------------------------------------------------

    function outSalt(Out calldata o) public pure returns (bytes32) {
        return keccak256(abi.encode(OUT, o));
    }

    function inSalt(In calldata i) public pure returns (bytes32) {
        return keccak256(abi.encode(IN, i));
    }

    /// @notice Where the vault's exit pays to fund `o`. Refused for a box that could not be sent or become its note: an
    ///         asset other than native BNB, an amount of zero, below the vault's minimum shield, or whose amount plus fee is
    ///         at or above MAX_AMOUNT, a target not listed or since listed by the vault as a token, a stub outside the field, no owner hash, or a deadline already passed;
    ///         and for one that could wait too long, a deadline more than MAX_TERM ahead.
    function outAddress(Out calldata o) external view returns (address) {
        if (o.asset != address(0)) revert NotNative(o.asset);
        _checkBox(o.asset, o.amount, o.fee, o.refundStub, o.ownerHash);
        if (!_storage().targets[o.target]) revert TargetNotListed(o.target);
        _checkNotAToken(o.target);
        if (block.timestamp > o.deadline) revert Expired(o.deadline);
        if (o.deadline > block.timestamp + MAX_TERM) revert TooFar(o.deadline);
        return _boxOf(outSalt(o));
    }

    /// @notice Where Relay delivers a withdrawal for `i`. Refused for an asset the vault does not list, and on the same
    ///         grounds as `outAddress` but the target, `minAmount` for the amount: one of zero would let any dust
    ///         complete the box.
    function inAddress(In calldata i) external view returns (address) {
        _checkBox(i.asset, i.minAmount, i.fee, i.stub, i.ownerHash);
        if (block.timestamp > i.deadline) revert Expired(i.deadline);
        if (i.deadline > block.timestamp + MAX_TERM) revert TooFar(i.deadline);
        return _boxOf(inSalt(i));
    }

    // ------------------------------------------------------------------
    // Out
    // ------------------------------------------------------------------

    /// @notice Makes `o`'s call with `o.amount` of BNB as its value, pays `o.fee` to the caller and shields for
    ///         `o.refundStub` what the call left of `amount` (the target cannot send BNB back: `receive` takes it
    ///         only from the box being pulled) and whatever BNB arrived above `amount + fee`.
    ///         Reverts, leaving the funds in the box, unless at least `amount + fee` arrived by the deadline and the call
    ///         succeeded and spent something. What is left below the vault's minimum shield goes back into the box,
    ///         where it waits for more (`shieldOut`) or the owner's sweep (`sweepOut`): a dust donation cannot make the
    ///         send revert.
    /// @return spent What the call took, measured.
    function send(Out calldata o, bytes calldata data, bytes calldata refundCiphertext)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 spent)
    {
        if (o.asset != address(0)) revert NotNative(o.asset);
        if (!_storage().targets[o.target]) revert TargetNotListed(o.target);
        _checkNotAToken(o.target);
        if (keccak256(data) != o.callHash) revert WrongCall();
        if (keccak256(refundCiphertext) != o.refundCiphertextHash) revert WrongCiphertext();
        if (block.timestamp > o.deadline) revert Expired(o.deadline);
        bytes32 salt = outSalt(o);
        (address box, uint256 received) = _open(salt, o.asset);
        if (received < o.amount + o.fee) revert NotEnough(received, o.amount + o.fee);

        spent = _spend(o, data);
        // received >= amount + fee and spent <= amount: what is left is never negative.
        uint256 back = _close(box, o.asset, o.fee, received - o.fee - spent, o.refundStub, refundCiphertext);
        emit Sent(box, salt, o.target, spent, o.fee, back);
    }

    /// @notice After `o`'s deadline, while it was never sent: pays the fee (all of the box, if less) to the caller and
    ///         shields the rest for `o.refundStub`. Until LATE_GRACE after the deadline, only once `amount + fee`
    ///         arrived. It calls no target, so a target no longer listed never keeps a box from its refund. A rest below
    ///         the vault's minimum shield goes back into the box, as in `send`, and the refund returns 0.
    function refund(Out calldata o, bytes calldata refundCiphertext)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 back)
    {
        if (keccak256(refundCiphertext) != o.refundCiphertextHash) revert WrongCiphertext();
        if (block.timestamp <= o.deadline) revert NotYet(o.deadline);
        bytes32 salt = outSalt(o);
        (address box, uint256 received) = _open(salt, o.asset);
        if (received == 0) revert NothingThere();
        if (block.timestamp <= uint256(o.deadline) + LATE_GRACE && received < o.amount + o.fee) {
            revert NotEnough(received, o.amount + o.fee);
        }

        uint256 fee = received < o.fee ? received : o.fee;
        back = _close(box, o.asset, fee, received - fee, o.refundStub, refundCiphertext);
        emit Refunded(box, salt, fee, back);
    }

    // ------------------------------------------------------------------
    // In
    // ------------------------------------------------------------------

    /// @notice Shields everything of `i.asset` at `i`'s address, less `i.fee` to the caller, as one note for `i.stub`.
    ///         Reverts, leaving the funds there, while less than `minAmount + fee` arrived; from LATE_GRACE after the
    ///         deadline, while no more than the fee did, which then becomes a note with no fee (`shieldIn`). What is left
    ///         after the fee below the vault's minimum shield goes back into the box, as in `send`, and makes no note:
    ///         the box closes, and it waits for more (`shieldIn`) or the owner's sweep (`sweepIn`).
    /// @return amount What the note holds: 0 when none was made.
    function complete(In calldata i, bytes calldata ciphertext)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amount)
    {
        if (keccak256(ciphertext) != i.ciphertextHash) revert WrongCiphertext();
        bytes32 salt = inSalt(i);
        (address box, uint256 received) = _open(salt, i.asset);
        // A note of nothing is no completion: more than the fee must arrive, whenever it is.
        if (received <= i.fee) revert NotEnough(received, i.fee);
        if (block.timestamp <= uint256(i.deadline) + LATE_GRACE && received < i.minAmount + i.fee) {
            revert NotEnough(received, i.minAmount + i.fee);
        }

        amount = _close(box, i.asset, i.fee, received - i.fee, i.stub, ciphertext);
        emit Completed(box, salt, amount, i.fee);
    }

    // ------------------------------------------------------------------
    // Everything else that arrives
    // ------------------------------------------------------------------

    /// @notice Shields all of `asset` waiting at `o`'s address as a note for `o.refundStub`, with no fee: any asset but
    ///         BNB at any time, and BNB once the box closed. Anyone may call it. The vault refuses an asset it does not
    ///         list; that one goes to the owner (`sweepOut`).
    /// @return amount What the note holds.
    function shieldOut(Out calldata o, address asset, bytes calldata refundCiphertext)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amount)
    {
        if (keccak256(refundCiphertext) != o.refundCiphertextHash) revert WrongCiphertext();
        bytes32 salt = outSalt(o);
        // Until the box closes, its own asset belongs to the closing: `refund` takes any amount after the grace.
        if (asset == o.asset && !_storage().closed[salt]) revert NotClosed();
        amount = _shieldLate(salt, asset, type(uint256).max, o.refundStub, refundCiphertext);
    }

    /// @notice As `shieldOut`, for an In box and its stub: a Relay refund in another asset than `i.asset`, anything
    ///         arriving after the completion, and, from LATE_GRACE after the deadline while the box is open, `i.asset`
    ///         at or below the fee. That much can never complete the box, which would leave nothing for its note: it
    ///         becomes the note in full, and the box stays open for a completion on more, which alone pays the fee.
    function shieldIn(In calldata i, address asset, bytes calldata ciphertext)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amount)
    {
        if (keccak256(ciphertext) != i.ciphertextHash) revert WrongCiphertext();
        bytes32 salt = inSalt(i);
        uint256 most = type(uint256).max;
        if (asset == i.asset && !_storage().closed[salt]) {
            if (block.timestamp <= uint256(i.deadline) + LATE_GRACE) revert NotClosed();
            most = i.fee;
        }
        amount = _shieldLate(salt, asset, most, i.stub, ciphertext);
    }

    /// @notice Sends all of `asset` waiting at `o`'s address to its owner, given as `owner` and `ownerSalt`, which
    ///         must hash to `o.ownerHash`: the call reveals the perps address, the only one that does. Anyone who knows
    ///         them may, for an asset the vault does not list, at any time. An asset the vault lists becomes a
    ///         note instead (`shieldOut`): only the owner may take it, ABANDON_AFTER the deadline, and only while the
    ///         vault refuses its note or the box holds less of it than the vault's minimum shield (see ABANDON_AFTER).
    ///         It pays nobody else.
    function sweepOut(Out calldata o, address asset, address owner, bytes32 ownerSalt)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amount)
    {
        _checkOwner(o.ownerHash, owner, ownerSalt);
        bytes32 salt = outSalt(o);
        _checkSweep(salt, asset, owner, o.deadline, o.refundStub);
        amount = _sweepTo(salt, asset, owner);
    }

    /// @notice As `sweepOut`, for an In box.
    function sweepIn(In calldata i, address asset, address owner, bytes32 ownerSalt)
        external
        nonReentrant
        whenNotPaused
        returns (uint256 amount)
    {
        _checkOwner(i.ownerHash, owner, ownerSalt);
        bytes32 salt = inSalt(i);
        _checkSweep(salt, asset, owner, i.deadline, i.stub);
        amount = _sweepTo(salt, asset, owner);
    }

    /// @notice The `ownerHash` a box names for `owner` and `ownerSalt`.
    function ownerHashOf(address owner, bytes32 ownerSalt) public pure returns (bytes32) {
        return keccak256(abi.encode(owner, ownerSalt));
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    /// @notice Whether a box may call `target`.
    function targets(address target) external view returns (bool) {
        return _storage().targets[target];
    }

    /// @notice Whether the box of `salt` was sent, refunded or completed.
    function closed(bytes32 salt) external view returns (bool) {
        return _storage().closed[salt];
    }

    // ------------------------------------------------------------------
    // Admin, guardian, upgrader
    // ------------------------------------------------------------------

    /// @notice Lists or delists a Relay contract. Delisting stops new sends to it at once; boxes made for it still refund.
    ///         Refused for an address without code, this bridge, the vault and any token the vault lists.
    function setTarget(address target, bool listed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setTarget(target, listed);
    }

    /// @notice Sends this contract's own balance of `asset` to `to`: what reached it rather than a box (a transfer to
    ///         the wrong address, BNB forced onto it). It holds nothing of any box between transactions, and the guard
    ///         keeps this out of every call that does.
    function rescue(address asset, address to) external nonReentrant whenNotPaused onlyRole(DEFAULT_ADMIN_ROLE) {
        if (to == address(0)) revert ZeroAddress();
        uint256 amount = _balance(asset);
        if (amount == 0) revert NothingThere();
        _pay(asset, to, amount);
        emit Rescued(asset, to, amount);
    }

    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(GUARDIAN_ROLE) {
        _unpause();
    }

    /// @notice Replaces the implementation and, unless paused, calls it with `data` in the same transaction. While the
    ///         bridge is paused only an upgrade with empty `data` passes: an emergency fix can land, and no call runs
    ///         with it, so nothing moves until the guardian unpauses or a later transaction calls the new code.
    function upgradeToAndCall(address newImplementation, bytes memory data) public payable override {
        if (data.length != 0 && paused()) revert CallWhilePaused();
        super.upgradeToAndCall(newImplementation, data);
    }

    /// @dev The new implementation must make the same boxes and shield into the same vault: one built with another
    ///      PerpsBox, or other compiler settings, would move every box address and strand what waits at the old ones.
    function _authorizeUpgrade(address implementation) internal view override onlyRole(UPGRADER_ROLE) {
        PerpsBridge next = PerpsBridge(payable(implementation));
        if (next.boxCodeHash() != boxCodeHash) revert BoxCodeChanged();
        if (address(next.vault()) != address(vault)) revert OtherVault();
    }

    /// @dev Renouncing or revoking may not leave a role without a holder: no target could be changed, nothing paused,
    ///      or no bug fixed. A holder can still hand a role over: grant it to the next, then leave.
    function _revokeRole(bytes32 role, address account) internal override returns (bool revoked) {
        revoked = super._revokeRole(role, account);
        if (revoked && getRoleMemberCount(role) == 0) revert LastHolder(role);
    }

    // ------------------------------------------------------------------
    // Internal
    // ------------------------------------------------------------------

    /// @dev Only the box being pulled may send BNB here.
    receive() external payable {
        if (msg.sender != PULLING.asAddress().tload()) revert UnexpectedSender();
    }

    /// @dev Closes the box of `salt`, once, and takes what is there. Its caller reverts, undoing both, when that is not
    ///      enough; the box is closed before any call that could reenter.
    function _open(bytes32 salt, address asset) private returns (address box, uint256 received) {
        BridgeStorage storage $ = _storage();
        if ($.closed[salt]) revert Closed();
        $.closed[salt] = true;
        return _pull(salt, asset);
    }

    /// @dev Deploys the box at `salt`'s address if needed and takes its whole balance of `asset`; returns what arrived
    ///      here, measured.
    function _pull(bytes32 salt, address asset) private returns (address box, uint256 received) {
        box = _boxOf(salt);
        if (box.code.length == 0) Create2.deploy(0, salt, type(PerpsBox).creationCode);
        uint256 before = _balance(asset);
        PULLING.asAddress().tstore(box);
        PerpsBox(payable(box)).sweep(asset);
        PULLING.asAddress().tstore(address(0));
        received = _balance(asset) - before;
    }

    /// @dev Makes `o`'s call with `o.amount` of BNB as its value and returns what it took, measured. The target cannot
    ///      send BNB back during the call (`receive` takes it only from the box being pulled), and a call that leaves
    ///      more than there was is refused.
    function _spend(Out calldata o, bytes calldata data) private returns (uint256 spent) {
        uint256 before = address(this).balance;
        (bool ok, bytes memory reason) = o.target.call{value: o.amount}(data);
        if (!ok) revert CallFailed(reason);
        uint256 afterCall = address(this).balance;
        if (afterCall > before || before - afterCall > o.amount) revert BadSpend(before, afterCall, o.amount);
        spent = before - afterCall;
        if (spent == 0) revert NothingSpent();
    }

    /// @dev A box's closing: `fee` to the caller, then `back` shielded for `stub`. Less than the vault's minimum shield
    ///      goes back into `box` instead, where the vault's refusal cannot keep the box from closing; returns what was
    ///      shielded.
    function _close(address box, address asset, uint256 fee, uint256 back, uint256 stub, bytes calldata ciphertext)
        private
        returns (uint256)
    {
        _pay(asset, msg.sender, fee);
        if (back < _minShield(asset)) {
            _pay(asset, box, back);
            return 0;
        }
        _shield(asset, back, stub, ciphertext);
        return back;
    }

    /// @dev Shields what waits at the box of `salt` in `asset`, with no fee. More than `most` is refused: an open box's
    ///      own asset above its fee belongs to the closing.
    function _shieldLate(bytes32 salt, address asset, uint256 most, uint256 stub, bytes calldata ciphertext)
        private
        returns (uint256 amount)
    {
        address box;
        (box, amount) = _pull(salt, asset);
        if (amount == 0) revert NothingThere();
        if (amount > most) revert NotClosed();
        _shield(asset, amount, stub, ciphertext);
        emit LateShielded(box, salt, asset, amount);
    }

    /// @dev The vault creates the note: it refuses a stub outside the field, entries it paused, an unlisted token, and
    ///      a token that delivers less than `amount`. The whole call then reverts, and the funds stay in the box.
    function _shield(address asset, uint256 amount, uint256 stub, bytes calldata ciphertext) private {
        if (amount == 0) return;
        if (asset == address(0)) {
            vault.shield{value: amount}(stub, ciphertext);
        } else {
            IERC20(asset).forceApprove(address(vault), amount);
            vault.shieldToken(asset, amount, stub, ciphertext);
        }
    }

    function _sweepTo(bytes32 salt, address asset, address to) private returns (uint256 amount) {
        if (to == address(0)) revert ZeroAddress();
        address box;
        (box, amount) = _pull(salt, asset);
        if (amount == 0) revert NothingThere();
        _pay(asset, to, amount);
        emit Swept(box, asset, to, amount);
    }

    /// @dev An asset the vault lists goes to the owner only by the owner's call, ABANDON_AFTER the deadline, while the
    ///      vault would refuse the note for `stub` of what waits at the box of `salt`: its entries paused, for every
    ///      asset or for this token, the stub outside the field, or less there than its minimum shield for the asset.
    ///      BNB is always listed and paused only with every entry. As much as the minimum or more is shielded instead.
    function _checkSweep(bytes32 salt, address asset, address owner, uint64 deadline, uint256 stub) private view {
        bool listed = true;
        bool tokenPaused;
        uint256 min;
        if (asset == address(0)) min = vault.minShield();
        else (listed, tokenPaused,,, min) = vault.tokenConfig(asset);
        if (!listed) return;
        if (msg.sender != owner) revert Listed(asset);
        if (block.timestamp <= uint256(deadline) + ABANDON_AFTER) revert NotYet(deadline);
        if (tokenPaused || stub >= NoteHash.FIELD || vault.entriesPaused()) return;
        if (_balanceOf(asset, _boxOf(salt)) >= min) revert Listed(asset);
    }

    function _pay(address asset, address to, uint256 amount) private {
        if (amount == 0) return;
        if (asset == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed(to);
        } else {
            IERC20(asset).safeTransfer(to, amount);
        }
    }

    function _balance(address asset) private view returns (uint256) {
        return _balanceOf(asset, address(this));
    }

    function _balanceOf(address asset, address account) private view returns (uint256) {
        return asset == address(0) ? account.balance : IERC20(asset).balanceOf(account);
    }

    function _boxOf(bytes32 salt) private view returns (address) {
        return Create2.computeAddress(salt, boxCodeHash);
    }

    /// @dev BNB, which the vault always takes, or a token it lists.
    function _listed(address asset) private view returns (bool listed) {
        if (asset == address(0)) return true;
        (listed,,,,) = vault.tokenConfig(asset);
    }

    /// @dev The least the vault shields of `asset`: BNB's minimum, or the token's.
    function _minShield(address asset) private view returns (uint256 min) {
        if (asset == address(0)) return vault.minShield();
        (,,,, min) = vault.tokenConfig(asset);
    }

    /// @dev What makes a box one the vault will take back: see `outAddress`. Its amount must make a note the vault
    ///      takes, at least its minimum shield.
    function _checkBox(address asset, uint256 amount, uint256 fee, uint256 stub, bytes32 ownerHash) private view {
        if (!_listed(asset)) revert AssetNotListed(asset);
        if (amount == 0 || amount >= MAX_AMOUNT || fee >= MAX_AMOUNT - amount) revert BadAmount();
        if (amount < _minShield(asset)) revert BadAmount();
        if (stub >= NoteHash.FIELD) revert NotAFieldElement();
        if (ownerHash == bytes32(0)) revert NoOwner();
    }

    function _checkOwner(bytes32 ownerHash, address owner, bytes32 ownerSalt) private pure {
        if (ownerHashOf(owner, ownerSalt) != ownerHash) revert WrongOwner();
    }

    /// @dev A target the vault lists as a token since it was listed here (by `listToken`, or the router's own listing):
    ///      a call to a token could approve or move funds, or leave them in this contract.
    function _checkNotAToken(address target) private view {
        if (_listed(target)) revert BadTarget(target);
    }

    /// @dev Only a contract other than this one and the vault (an address without code would take any call's value),
    ///      and not a token the vault lists, whose call could approve or move a box's funds.
    function _setTarget(address target, bool listed) private {
        if (target == address(0)) revert ZeroAddress();
        if (listed && (target.code.length == 0 || target == address(this) || target == address(vault))) {
            revert BadTarget(target);
        }
        if (listed && _listed(target)) revert BadTarget(target);
        _storage().targets[target] = listed;
        emit TargetSet(target, listed);
    }

    function _storage() private pure returns (BridgeStorage storage $) {
        assembly ("memory-safe") {
            $.slot := BRIDGE_STORAGE
        }
    }
}
