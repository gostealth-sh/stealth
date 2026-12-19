// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {PoseidonMerkleTree} from "./PoseidonMerkleTree.sol";
import {NoteHash} from "./libraries/NoteHash.sol";
import {SwapLib} from "./libraries/SwapLib.sol";
import {RegistrationLib} from "./libraries/RegistrationLib.sol";
import {AdminLib} from "./libraries/AdminLib.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {IPoseidon2Hash4} from "./interfaces/IPoseidon2Hash4.sol";
import {IAccount, IEntryPoint, PackedUserOperation} from "./interfaces/IERC4337.sol";

/// @title PrivateVault
/// @notice A private balance of BNB and of listed ERC-20 tokens on BNB Chain. Shielding moves an asset into this vault
///         and creates an encrypted note; inside, notes are spent with a zero-knowledge proof and a signature by the
///         owner's wallet, so amounts, assets, senders and recipients stay private; unshielding sends the asset to any
///         address.
///         Shielding and private sends carry no fee. An exit pays EXIT_FEE_BPS of what it pays out: in BNB to the
///         fee collector (half to the team, half to buying STEALTH and burning it), in a token to the token fee
///         recipient.
/// @dev A note holds an amount of one asset in its base units (the circuit calls it shares): BNB in wei, a token in
///      its smallest unit. A transaction spends three notes and creates four: a main pair of one private asset, a
///      BNB fee pair that pays the operation's gas, and a zero-value BNB pad, so that it inserts two pairs of
///      leaves. What leaves the notes is public: `exitAmount` of `exitAsset` out of the main pair, `feeAmount` of
///      BNB out of the fee pair. A private send has `exitAsset == 0`, whatever its asset.
///      Every spend is authorized by the owner's wallet, which signs EIP-712 `Spend(bytes32 transaction)` under this
///      vault's domain. The vault computes that digest itself, from the very public inputs it gives the verifier, for
///      every proof it verifies (`_publicInputs`), and the proof shows that the notes' owner signed it. A digest is
///      never taken from a caller: the circuit alone shows only that the owner signed some 32 bytes.
///      A spend whose recipient is this vault is a private swap: an exit and a shield in one operation, atomic. Its
///      order rides in `ext.data`, bound to the proof. It settles through the terminal's router, measured on this
///      vault's own balance, or refunds the input as a note. See SwapLib and docs/bnb/trading-terminal.md.
///      The vault is also an ERC-4337 account: a UserOperation carries a transaction and its proof, and the private
///      state change happens in `validateUserOp`. Each operation pays its own gas in BNB out of the notes it spends
///      (`ext.gasFee`, bound to the proof), at least the operation's maximum cost, deposited in the EntryPoint in the
///      same validation: the deposit never pays for anyone. The EntryPoint pays the bundle's beneficiary only for gas:
///      what the operation used, and its preVerificationGas, which it charges in full whether used or not. That one is
///      capped at MAX_PRE_VERIFICATION_GAS, so a submitter cannot relabel unused verification gas as preVerificationGas
///      and be paid for it. The proof also bounds the gas price: the operation's maxFeePerGas may not exceed
///      `ext.maxFeePerGas`, the price the SDK took from the bundler's quote, and the EntryPoint charges
///      min(maxFeePerGas, maxPriorityFeePerGas + basefee) per unit of gas. So a submitter is paid at most the gas the
///      EntryPoint charges (what the operation used, its preVerificationGas, and the EntryPoint's penalty on unused
///      execution gas) times `ext.maxFeePerGas`. The rest of `ext.gasFee` stays in the deposit and is swept to the fee
///      collector, never to a submitter, so no BNB leaves the notes without the exit fee and the large-exit hold but
///      gas the EntryPoint charges at a price the prover signed.
///      Exits are paid in execution. A BNB exit paying out more than `largeExitThreshold` waits LARGE_EXIT_DELAY; a
///      token exit waits as long when it pays out more than the token's threshold or would take the token's exits of
///      the current TOKEN_WINDOW above its cap. The guardian can stop a waiting exit, once, for STOP_LIMIT at most.
///      The vault runs behind an ERC-1967 proxy (UUPS) and has three OpenZeppelin roles:
///      - UPGRADER_ROLE replaces the implementation. The verifier is an immutable of the implementation, so a new
///        verifier comes with a new implementation. Only an upgrader grants or revokes it: the admin cannot make itself
///        one.
///      - GUARDIAN_ROLE pauses every spend of a note and every payout (`pause`), stops new BNB or a token from
///        entering, pauses swaps, and stops an exit not yet paid, once, for up to STOP_LIMIT, or resumes it earlier.
///      - DEFAULT_ADMIN_ROLE grants and revokes itself and the guardian, sets the large-exit threshold, the minimum
///        shields and the fee collector, lists tokens, sets their limits and the token fee recipient, names the swap
///        router and sets the swap limits, the gas fee's ceiling among them.
///      State lives in the proxy and is written by `initialize`. An upgrade may only append storage variables.
contract PrivateVault is
    PoseidonMerkleTree,
    EIP712,
    IAccount,
    ReentrancyGuardTransient,
    UUPSUpgradeable,
    AccessControlUpgradeable,
    PausableUpgradeable
{
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------
    // Types
    // ------------------------------------------------------------------

    struct Keys {
        uint256 opk; // owner public key, H(nk, wallet key): see circuits/crates/note
        bytes32 viewKey; // X25519 public key for note encryption
    }

    /// @dev Bound to the proof through extDataHash, so nobody can change it after the prover signs off.
    struct ExtData {
        address recipient; // receives the exit, less the gas fee and the exit fee; this vault: a swap
        address caller; // if non-zero, only this address may submit (this contract for ERC-4337)
        uint256 gasFee; // wei of BNB leaving: the operation's gas (ERC-4337 only; zero for `transact`)
        uint256 maxFeePerGas; // the most the operation's maxFeePerGas may be (ERC-4337 only; zero for `transact`)
        bytes data; // ERC-4337: abi.encode(minCallGasLimit); a swap: abi.encode(minCallGasLimit, SwapLib.SwapOrder)
        bytes ciphertext0;
        bytes ciphertext1;
        bytes ciphertext2;
        bytes ciphertext3;
    }

    struct Transaction {
        uint256 root;
        uint256[3] nullifiers; // main pair, then the BNB fee note
        uint256[4] commitments; // main pair, the BNB fee change, the zero-value pad
        address exitAsset; // 0 = BNB, or nothing leaves the main pair
        uint256 exitAmount; // in exitAsset units, out of the main pair
        uint256 feeAmount; // BNB out of the fee pair
        ExtData ext;
    }

    /// @dev An exit waiting to be paid: in execution of its UserOperation, or after LARGE_EXIT_DELAY when held.
    ///      `asset` is 0 for BNB. `stoppedUntil` is 0 until the guardian stops it; it is then stopped while
    ///      `block.timestamp < stoppedUntil`, and a non-zero value refuses another stop.
    struct Exit {
        uint128 amount;
        uint64 payableAt;
        uint64 stoppedUntil;
        address recipient;
        address asset;
    }

    struct TokenConfig {
        bool listed;
        bool entriesPaused;
        uint256 largeExitThreshold; // a net exit above it waits LARGE_EXIT_DELAY
        uint256 windowCap; // net exits per TOKEN_WINDOW above which exits wait LARGE_EXIT_DELAY
        uint256 minShield; // the least `shieldToken` takes, in base units; 0 until set; at most the threshold
    }

    /// @notice BNB exits paid at once in the current TOKEN_WINDOW, and their cap: a BNB exit that would go above it waits
    ///         LARGE_EXIT_DELAY, as a token's exit does above its window cap. A cap of zero, until the admin sets one,
    ///         holds every BNB exit.
    struct NativeWindow {
        uint64 start;
        uint256 out; // net BNB exits payable at once, created in the current window
        uint256 cap;
    }

    /// @dev Invariant: token.balanceOf(vault) >= backing + pendingExits + pendingSwaps + feesAccrued.
    struct TokenBook {
        uint256 backing; // the token held by notes
        uint256 pendingExits; // decided, not yet paid
        uint256 feesAccrued; // exit fees, for the token fee recipient
        uint64 windowStart;
        uint256 windowOut; // net exits payable at once, created in the current window (sales count in none)
        uint256 pendingSwaps; // recorded in swaps, not yet settled or refunded
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------

    event KeysRegistered(address indexed owner, uint256 opk, bytes32 viewKey);
    event NoteAdded(uint256 indexed index, uint256 commitment, bytes ciphertext);
    /// @notice `index` is the leaf of the note created.
    event Shielded(address indexed from, uint256 indexed index, uint256 amount);
    event NullifierSpent(uint256 indexed nullifier);
    /// @notice A spend that took BNB out of the notes: `amount` goes to `recipient` (in this transaction, in
    ///         execution, or at `payableAt` when held), after `exitFee` to the fee collector and `gasFee` for the
    ///         operation. `exitId` is the transaction's first nullifier.
    event ExitCreated(
        uint256 indexed exitId,
        address indexed recipient,
        uint256 amount,
        uint256 exitFee,
        uint256 gasFee,
        uint64 payableAt
    );
    event ExitPaid(uint256 indexed exitId, address indexed recipient, uint256 amount);
    /// @notice The guardian stopped an exit: it cannot be paid before `until`, unless resumed earlier.
    event ExitStopped(uint256 indexed exitId, uint64 until);
    event ExitResumed(uint256 indexed exitId);
    event FeesSwept(address indexed collector, uint256 amount);
    /// @notice Vault totals after every change.
    event VaultUpdated(uint256 totalBacking, uint256 pendingExitTotal);
    event EntriesPaused(bool paused);
    event NativeLimitsSet(uint256 largeExitThreshold, uint256 windowCap);
    event MinShieldSet(uint256 minShield);
    event TokenMinShieldSet(address indexed token, uint256 minShield);
    event FeeCollectorSet(address indexed collector);

    event TokenListed(address indexed token, uint256 largeExitThreshold, uint256 windowCap);
    event TokenLimitsSet(address indexed token, uint256 largeExitThreshold, uint256 windowCap);
    event TokenEntriesPaused(address indexed token, bool paused);
    event TokenFeeRecipientSet(address indexed recipient);
    /// @notice `index` is the leaf of the note created.
    event TokenShielded(address indexed from, address indexed token, uint256 indexed index, uint256 amount);
    /// @notice A spend that took a token out of the notes: `amount` of it goes to `recipient` after `exitFee` to the
    ///         token fee recipient; `gasFee` BNB paid the operation, out of the fee note.
    event TokenExitCreated(
        uint256 indexed exitId,
        address indexed token,
        address indexed recipient,
        uint256 amount,
        uint256 exitFee,
        uint256 gasFee,
        uint64 payableAt
    );
    event TokenExitPaid(uint256 indexed exitId, address indexed token, address indexed recipient, uint256 amount);
    event TokenFeesSwept(address indexed token, address indexed recipient, uint256 amount);
    /// @notice A token's totals after every change.
    event TokenBookUpdated(address indexed token, uint256 backing, uint256 pendingExits);

    // ------------------------------------------------------------------
    // Errors
    // ------------------------------------------------------------------

    error ZeroAddress();
    error ZeroAmount();
    error AmountTooLarge();
    error AmountBelowMinimum();
    error NotAFieldElement();
    error UnknownRoot();
    error NullifierAlreadySpent();
    error DuplicateNullifier();
    error InvalidProof();
    error InvalidSignature();
    error SignatureExpired();
    error WrongCaller();
    error FeeExceedsExit();
    error NotEntryPoint();
    error InvalidUserOp();
    error GasFeeBelowCost();
    error GasFeeNotAllowed();
    error EntriesArePaused();
    error ThresholdOutOfRange();
    error NoSuchExit();
    error ExitNotDue();
    error ExitIsStopped();
    error ExitNotStopped();
    error ExitAlreadyStopped();
    error NativeTransferFailed();
    error WrongHasher();
    error NotAToken();
    error TokenNotListed();
    error TokenAlreadyListed();
    error TokenAmountMismatch();
    error FeeAmountNotGasFee();
    error TokenLimitsOutOfRange();
    error GasFeeAboveCeiling();
    error BadCiphertextLength();
    error PreVerificationGasTooHigh();
    error GasPriceTooHigh();
    error MinShieldAboveThreshold();

    // ------------------------------------------------------------------
    // Constants and immutables
    // ------------------------------------------------------------------

    /// @notice May replace the implementation, and grant and revoke this role.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    /// @notice May pause spends and payouts, stop entries, and stop an exit not yet paid or resume it.
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The exit fee: 1% of what an exit pays out after its gas fee.
    uint256 public constant EXIT_FEE_BPS = SwapLib.EXIT_FEE_BPS;
    /// @notice How long a held exit waits, stoppable by the guardian.
    uint256 public constant LARGE_EXIT_DELAY = AdminLib.LARGE_EXIT_DELAY;
    /// @notice The longest the guardian can stop an exit: after it, the exit is released and anyone can pay it.
    uint256 public constant STOP_LIMIT = 7 days;
    /// @notice The window over which a token's exits paid at once are capped.
    uint256 public constant TOKEN_WINDOW = AdminLib.TOKEN_WINDOW;
    /// @notice A note holds less than 2^120 base units: the circuit range-checks every amount to 120 bits.
    uint256 public constant MAX_AMOUNT = SwapLib.MAX_AMOUNT;
    /// @notice The length of every note ciphertext the SDK writes (`NOTE_CIPHERTEXT_LENGTH` in its encryption.ts), so
    ///         that no wallet's notes stand out by their length. A transaction's `ciphertext0..3` is empty or this long;
    ///         the ciphertext of a shield, a token shield or a swap order is exactly this long, since its note must be
    ///         readable by its owner. Any other is refused with BadCiphertextLength.
    uint256 public constant NOTE_CIPHERTEXT_LENGTH = SwapLib.NOTE_CIPHERTEXT_LENGTH;
    /// @notice The most preVerificationGas an operation with a gas price may carry: what the largest operation the SDK
    ///         builds needs, with a margin. That operation is a swap: the transaction with four ciphertexts of
    ///         NOTE_CIPHERTEXT_LENGTH, `ext.data` holding a swap order with a ciphertext of the same length, and the
    ///         8,768-byte proof. As `handleOps` calldata of one operation it is 12,164 bytes (VaultPreVerificationGasTest
    ///         measures it). preVerificationGas pays a bundle's intrinsic gas and its calldata: priced as if every byte
    ///         were non-zero, 21,000 + 16 x 12,164 = 215,624 gas; Alto adds 18,300 per operation and 4 per word of it,
    ///         about 19,800, for 235,432; the SDK takes the bundler's estimate plus 10%, at most 258,975. BNB Chain has
    ///         no L1 data fee, and EIP-7623's calldata floor does not bind a bundle whose proof verification costs
    ///         millions of gas, so nothing else enters it. 300,000 covers that with room; what a submitter could
    ///         relabel up to it is paid at `ext.maxFeePerGas` at most, which the proof binds: about 0.000015 BNB at
    ///         0.05 gwei.
    uint256 public constant MAX_PRE_VERIFICATION_GAS = 300_000;
    uint256 private constant SIG_VALIDATION_FAILED = 1;
    /// @dev The EIP-712 type the owner's wallet signs for every spend: `Spend(bytes32 transaction)`.
    bytes32 private constant SPEND_TYPEHASH = keccak256("Spend(bytes32 transaction)");
    /// @dev Noir's Poseidon2::hash([1, 2], 2) (noir-lang/poseidon v0.3.0): the tree's hasher must agree, since the
    ///      tree's empty subtrees are Poseidon2 constants (MerkleTreeLib.ZEROS).
    uint256 private constant HASH_2_OF_12 = 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383;
    /// @dev Noir's Poseidon2::hash([1, 2, 3, 4], 4) (noir-lang/poseidon v0.3.0): the four-input hasher must agree.
    uint256 private constant HASH_4_OF_1234 = 0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9;

    IVerifier public immutable verifier;
    IEntryPoint public immutable entryPoint;
    /// @notice The four-input Poseidon2 hasher of token note commitments.
    IPoseidon2Hash4 public immutable hasher4;

    // ------------------------------------------------------------------
    // Storage: BNB, exits and keys
    // ------------------------------------------------------------------

    /// @notice BNB backing every BNB note.
    uint256 public totalBacking;
    /// @notice BNB of exits decided and not yet paid. It no longer backs any note.
    uint256 public pendingExitTotal;
    /// @notice BNB exit fees collected and not yet swept to the fee collector.
    uint256 public feesAccrued;
    /// @notice A BNB exit paying out more than this waits LARGE_EXIT_DELAY.
    uint256 public largeExitThreshold;
    /// @notice Receives the BNB exit fees and what operations overpaid for gas.
    address public feeCollector;
    /// @notice While true, nothing enters the notes from outside: `shield`, every `shieldToken` and a swap's settlement
    ///         revert (the swap is refunded). Spends and exits are not affected.
    bool public entriesPaused;
    /// @notice The least BNB `shield` takes: every shield inserts a pair of leaves, so dust costs its sender this
    ///         much at least, locked in a note. Never above `largeExitThreshold`.
    uint256 public minShield;

    /// @notice Exits not yet paid, by first nullifier.
    mapping(uint256 => Exit) public exits;
    mapping(uint256 => bool) public nullifierSpent;
    mapping(address => Keys) public keysOf;
    mapping(address => uint256) public registerNonces;

    // ------------------------------------------------------------------
    // Storage: tokens
    // ------------------------------------------------------------------

    mapping(address => TokenConfig) public tokenConfig;
    mapping(address => TokenBook) public tokenBook;
    /// @notice Receives the token exit fees.
    address public tokenFeeRecipient;

    // ------------------------------------------------------------------
    // Storage: swaps
    // ------------------------------------------------------------------

    SwapLib.State internal _swap;

    // ------------------------------------------------------------------
    // Storage: the window of BNB exits (appended)
    // ------------------------------------------------------------------

    /// @notice See NativeWindow.
    NativeWindow public nativeWindow;

    constructor(
        string memory name_,
        IVerifier verifier_,
        IPoseidon2 hasher_,
        IPoseidon2Hash4 hasher4_,
        IEntryPoint entryPoint_
    ) PoseidonMerkleTree(hasher_) EIP712(name_, "1") {
        if (
            address(verifier_) == address(0) || address(entryPoint_) == address(0) || address(hasher_) == address(0)
                || address(hasher4_) == address(0)
        ) revert ZeroAddress();
        // The tree mixes the hasher's hashes with constant Poseidon2 zeros: another function would make new notes
        // unprovable.
        if (hasher_.hash_2(1, 2) != HASH_2_OF_12) revert WrongHasher();
        // The tree's hasher answers a four-argument call with a wrong hash instead of reverting: refuse it here.
        if (hasher4_.hash_4(1, 2, 3, 4) != HASH_4_OF_1234) revert WrongHasher();
        verifier = verifier_;
        entryPoint = entryPoint_;
        hasher4 = hasher4_;
        _disableInitializers();
    }

    /// @notice Writes the proxy's initial state: the empty tree, the threshold, the fee collector, the least BNB a shield
    ///         takes (script/Deploy.s.sol: 0.01 BNB unless MIN_SHIELD says otherwise; at most the threshold) and the
    ///         roles.
    function initialize(
        uint256 largeExitThreshold_,
        uint256 nativeWindowCap,
        address feeCollector_,
        address admin,
        address upgrader,
        address guardian_,
        uint256 minShield_
    ) external initializer {
        if (admin == address(0) || upgrader == address(0) || guardian_ == address(0) || feeCollector_ == address(0)) {
            revert ZeroAddress();
        }
        __AccessControl_init();
        __Pausable_init();
        _initTree();
        _setNativeLimits(largeExitThreshold_, nativeWindowCap);
        feeCollector = feeCollector_;
        emit FeeCollectorSet(feeCollector_);
        _setMinShield(minShield_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, upgrader);
        _grantRole(GUARDIAN_ROLE, guardian_);
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
    }

    // ------------------------------------------------------------------
    // Key registry
    // ------------------------------------------------------------------

    function register(uint256 opk, bytes32 viewKey) external {
        _register(msg.sender, opk, viewKey);
    }

    /// @notice Registers keys for `owner` with an EIP-712 signature (EOA or ERC-1271), submitted by anyone.
    function registerFor(address owner, uint256 opk, bytes32 viewKey, uint256 deadline, bytes calldata signature)
        external
    {
        RegistrationLib.check(registerNonces, _domainSeparatorV4(), owner, opk, viewKey, deadline, signature);
        _register(owner, opk, viewKey);
    }

    // ------------------------------------------------------------------
    // Guardian, admin and upgrades
    // ------------------------------------------------------------------

    /// @notice Stops every spend of a note and every payout until `unpause`. Shielding and key registration keep
    ///         working.
    function pause() external onlyRole(GUARDIAN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(GUARDIAN_ROLE) {
        _unpause();
    }

    /// @notice Stops (or resumes) new BNB and every listed token entering notes: one switch for an emergency. It
    ///         cannot touch anything already inside. A token can also be closed alone (`setTokenEntriesPaused`).
    function setEntriesPaused(bool paused) external onlyRole(GUARDIAN_ROLE) {
        entriesPaused = paused;
        emit EntriesPaused(paused);
    }

    /// @notice Stops (or resumes) a listed token entering notes. It cannot touch anything already inside.
    function setTokenEntriesPaused(address token, bool paused) external onlyRole(GUARDIAN_ROLE) {
        _listed(token).entriesPaused = paused;
        emit TokenEntriesPaused(token, paused);
    }

    /// @notice Stops an exit not yet paid, of any asset, for STOP_LIMIT: its amount stays reserved for it, and it is
    ///         released at the end, unless the guardian resumes it earlier. Once per exit, so a stop cannot be renewed:
    ///         holding funds longer takes the global `pause`, or an upgrade.
    function stopExit(uint256 exitId) external onlyRole(GUARDIAN_ROLE) {
        Exit storage e = exits[exitId];
        if (e.amount == 0) revert NoSuchExit();
        if (e.stoppedUntil != 0) revert ExitAlreadyStopped();
        uint64 until = uint64(block.timestamp + STOP_LIMIT);
        e.stoppedUntil = until;
        emit ExitStopped(exitId, until);
    }

    /// @notice Lets a stopped exit be paid again before STOP_LIMIT is over, from its original time.
    function resumeExit(uint256 exitId) external onlyRole(GUARDIAN_ROLE) {
        Exit storage e = exits[exitId];
        if (e.amount == 0) revert NoSuchExit();
        if (block.timestamp >= e.stoppedUntil) revert ExitNotStopped();
        e.stoppedUntil = uint64(block.timestamp);
        emit ExitResumed(exitId);
    }

    /// @notice Sets the payout above which a BNB exit waits LARGE_EXIT_DELAY (from AdminLib.MIN_LARGE_EXIT_THRESHOLD,
    ///         0.14 BNB, to AdminLib.MAX_LARGE_EXIT_THRESHOLD, 140,000 BNB; never below `minShield`) and the cap on BNB
    ///         exits paid at once per TOKEN_WINDOW (from the threshold to the same maximum). The vault has no getter for
    ///         the range: it had to shed code. Admin only: a guardian key alone cannot open the way for
    ///         large exits.
    function setNativeLimits(uint256 threshold, uint256 windowCap) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setNativeLimits(threshold, windowCap);
    }

    function _setNativeLimits(uint256 threshold, uint256 windowCap) private {
        largeExitThreshold = AdminLib.setNativeLimits(nativeWindow, threshold, windowCap, minShield);
    }

    function setFeeCollector(address collector) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (collector == address(0)) revert ZeroAddress();
        feeCollector = collector;
        emit FeeCollectorSet(collector);
    }

    /// @notice Lists `token`: it can be shielded from now on. A listed token stays listed, since its notes stay
    ///         spendable; `setTokenEntriesPaused` closes it to new deposits. The token must be a plain ERC-20: no fee
    ///         on transfer, no rebasing, no transfer hooks (see docs/bnb/multi-asset.md).
    /// @param threshold A net exit above it waits LARGE_EXIT_DELAY, in the token's base units.
    /// @param windowCap Net exits paid at once per TOKEN_WINDOW; an exit that would go above it waits too.
    function listToken(address token, uint256 threshold, uint256 windowCap) external onlyRole(DEFAULT_ADMIN_ROLE) {
        AdminLib.listToken(tokenConfig, token, threshold, windowCap);
    }

    /// @notice Changes a listed token's limits. Exits already created keep their time.
    function setTokenLimits(address token, uint256 threshold, uint256 windowCap) external onlyRole(DEFAULT_ADMIN_ROLE) {
        AdminLib.setTokenLimits(tokenConfig, token, threshold, windowCap);
    }

    /// @notice Sets the least BNB `shield` takes, at most `largeExitThreshold`: a minimum cannot close entries, which is
    ///         the guardian's power (`setEntriesPaused`).
    function setMinShield(uint256 minShield_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _setMinShield(minShield_);
    }

    /// @notice Sets the least of a listed token `shieldToken` takes, in its base units, at most the token's large-exit
    ///         threshold, as for BNB.
    function setTokenMinShield(address token, uint256 minShield_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        AdminLib.setTokenMinShield(tokenConfig, token, minShield_);
    }

    function setTokenFeeRecipient(address recipient) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (recipient == address(0)) revert ZeroAddress();
        tokenFeeRecipient = recipient;
        emit TokenFeeRecipientSet(recipient);
    }

    /// @notice Names the terminal's router; zero stops new swaps. A swap already recorded uses the router of its execution.
    function setSwapRouter(address router) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _swap.router = router;
        emit SwapLib.SwapRouterSet(router);
    }

    /// @notice Sets the most BNB per swap and the gas fee's ceiling, within bounds in SwapLib. Buys have no cap over
    ///         time.
    function setSwapLimits(uint256 maxSwapIn, uint256 maxGasFee) external onlyRole(DEFAULT_ADMIN_ROLE) {
        SwapLib.setLimits(_swap, maxSwapIn, maxGasFee);
    }

    /// @notice Stops (or resumes) new swaps and the settlement of recorded ones. Recorded ones are then refunded.
    function setSwapsPaused(bool paused) external onlyRole(GUARDIAN_ROLE) {
        _swap.paused = paused;
        emit SwapLib.SwapsPausedSet(paused);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    // ------------------------------------------------------------------
    // Private side
    // ------------------------------------------------------------------

    /// @notice Moves `msg.value` BNB, at least `minShield`, into a note completed with `stub`. No fee.
    /// @param stub H(opk, rho, r), chosen by the note owner so nobody else can recognise the note.
    /// @param ciphertext Encrypted note data for the owner's wallet to recover it: NOTE_CIPHERTEXT_LENGTH bytes.
    function shield(uint256 stub, bytes calldata ciphertext) external payable nonReentrant returns (uint32 index) {
        _checkShieldCiphertext(ciphertext.length);
        if (entriesPaused) revert EntriesArePaused();
        if (stub >= NoteHash.FIELD) revert NotAFieldElement();
        if (msg.value == 0) revert ZeroAmount();
        if (msg.value < minShield) revert AmountBelowMinimum();
        if (msg.value >= MAX_AMOUNT) revert AmountTooLarge();

        totalBacking += msg.value;
        uint256 cm = NoteHash.commitment(hasher, stub, msg.value);
        index = _insertPair(cm, 0);

        emit Shielded(msg.sender, index, msg.value);
        emit NoteAdded(index, cm, ciphertext);
        emit VaultUpdated(totalBacking, pendingExitTotal);
    }

    /// @notice Moves `amount` of a listed token from the caller (who approved it) into a note completed with `stub`.
    ///         No fee. The note is inserted beside an empty leaf, and `ciphertext` is NOTE_CIPHERTEXT_LENGTH bytes, as a
    ///         BNB shield's.
    /// @dev Refused unless the vault's balance grows by exactly `amount`: a fee-on-transfer token cannot back notes
    ///      with less than they claim.
    function shieldToken(address token, uint256 amount, uint256 stub, bytes calldata ciphertext)
        external
        nonReentrant
        returns (uint32 index)
    {
        _checkShieldCiphertext(ciphertext.length);
        AdminLib.takeToken(tokenConfig, tokenBook, token, amount, stub, entriesPaused);
        uint256 cm = NoteHash.commitment(hasher, hasher4, stub, amount, token);
        index = _insertPair(cm, 0);

        emit TokenShielded(msg.sender, token, index, amount);
        emit NoteAdded(index, cm, ciphertext);
    }

    /// @notice Spends three notes, creates four and optionally exits an asset to a recipient. Anyone can submit it (or
    ///         only `ext.caller`), paying their own gas: a submitter is never paid from the notes, so every amount
    ///         leaving here goes through the exit fee and the hold. The exit is paid at once, unless held; a payout
    ///         the recipient (or the token) refuses reverts the whole transaction.
    function transact(Transaction calldata t, bytes calldata proof) external nonReentrant whenNotPaused {
        if (t.ext.caller == address(this)) revert WrongCaller();
        if (t.ext.caller != address(0) && msg.sender != t.ext.caller) revert WrongCaller();
        // No gas price either: one encoding of a direct transaction's ext.
        if (t.ext.gasFee != 0 || t.ext.maxFeePerGas != 0) revert GasFeeNotAllowed();
        (,, bool held) = _transact(t, proof, false);
        if (t.ext.recipient == address(this)) _runSwap(t.nullifiers[0]);
        else if (!held) _payExit(t.nullifiers[0]);
    }

    /// @notice Gives back, as a note, a swap whose execution never completed. Anyone can call it, after its deadline,
    ///         while swaps are paused too. No token is called, so no token or router can stop it.
    function refundSwap(uint256 id) external nonReentrant whenNotPaused {
        _refundSwap(id, true);
    }

    /// @notice Pays a held exit once its delay is over, or an exit whose execution step did not pay it, unless the
    ///         guardian's stop on it still runs. Anyone can call it; the asset goes to the exit's recipient.
    function releaseExit(uint256 exitId) external nonReentrant whenNotPaused {
        Exit memory e = exits[exitId];
        if (e.amount == 0) revert NoSuchExit();
        if (block.timestamp < e.stoppedUntil) revert ExitIsStopped();
        if (block.timestamp < e.payableAt) revert ExitNotDue();
        _payExit(exitId);
    }

    /// @notice Sends the BNB exit fees, and what operations overpaid for gas, to the fee collector. Anyone can call
    ///         it.
    /// @dev Every operation deposits its own maximum cost in its validation, so the deposit left between bundles is
    ///      only what operations paid and did not use.
    function sweepFees() external nonReentrant {
        uint256 deposit = entryPoint.balanceOf(address(this));
        if (deposit != 0) entryPoint.withdrawTo(payable(address(this)), deposit);
        uint256 amount = feesAccrued + deposit;
        if (amount == 0) return;
        feesAccrued = 0;
        _send(feeCollector, amount);
        emit FeesSwept(feeCollector, amount);
    }

    /// @notice Sends a token's accrued exit fees to the token fee recipient. Anyone can call it.
    function sweepTokenFees(address token) external nonReentrant {
        AdminLib.sweepTokenFees(tokenBook[token], token, tokenFeeRecipient);
    }

    /// @dev Only the EntryPoint sends BNB here outside `shield` (a withdrawal of the deposit), and a swap's step, so the
    ///      balance is always the notes, the pending exits and swaps, and the fees.
    receive() external payable {
        if (msg.sender != address(entryPoint) && !SwapLib.isSettling()) revert NotEntryPoint();
    }

    // ------------------------------------------------------------------
    // ERC-4337
    // ------------------------------------------------------------------

    /// @notice Validates and applies a private transaction carried in `userOp.signature` as
    ///         `abi.encode(Transaction, proof)`. The proof names this contract as `ext.caller`, and `ext.data` is
    ///         `abi.encode(minCallGasLimit)`, a swap's order after it. The gas fee, out of the BNB leaving, goes into
    ///         this account's EntryPoint deposit here; the exit, if any, is paid in execution (`execute4337`), or later
    ///         when held. A swap is recorded here and returns its deadline as validUntil.
    /// @dev The proof fixes no gas limit and only a ceiling on the price, so bundlers can estimate and price the
    ///      operation. A bundler could hurt the user by starving execution, which `minCallGasLimit` prevents, by moving
    ///      unused verification gas into preVerificationGas, which the EntryPoint pays out in full, and which
    ///      MAX_PRE_VERIFICATION_GAS bounds, or by raising the price until the EntryPoint pays it the whole gas fee,
    ///      which `ext.maxFeePerGas` bounds. The EntryPoint (v0.8) prices gas at min(maxFeePerGas, maxPriorityFeePerGas
    ///      + basefee), never above maxFeePerGas, so the priority fee needs no bound of its own. An operation at a gas
    ///      price of zero (an estimate) pays no one: it passes whatever `ext.maxFeePerGas` is, and its
    ///      preVerificationGas is not bounded. The operation must pay at least its maximum cost, so the deposit never
    ///      pays for anyone. An invalid proof returns SIG_VALIDATION_FAILED instead of reverting, as ERC-4337 expects
    ///      of a bad signature: wallets can then estimate gas with a placeholder proof and prove only once. Nothing is
    ///      written in that case.
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256)
        external
        whenNotPaused
        returns (uint256)
    {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        // Not from inside another of this vault's calls: the notes would be spent and the execution would hit the guard.
        if (_reentrancyGuardEntered()) revert ReentrancyGuardReentrantCall();
        (Transaction memory t, bytes memory proof) = abi.decode(op.signature, (Transaction, bytes));

        if (t.ext.caller != address(this)) revert WrongCaller();
        if (op.initCode.length != 0 || op.paymasterAndData.length != 0) revert InvalidUserOp();
        if (keccak256(op.callData) != keccak256(abi.encodeCall(this.execute4337, (t.nullifiers[0])))) {
            revert InvalidUserOp();
        }
        // One nonce key per first nullifier: operations from different users never queue behind each other.
        if (op.nonce != uint256(uint192(t.nullifiers[0])) << 64) revert InvalidUserOp();
        uint256 minCallGasLimit = abi.decode(t.ext.data, (uint256));
        uint256 callGasLimit = uint128(uint256(op.accountGasLimits));
        if (callGasLimit < minCallGasLimit) revert InvalidUserOp();

        uint256 maxFeePerGas = uint128(uint256(op.gasFees));
        if (maxFeePerGas > t.ext.maxFeePerGas) revert GasPriceTooHigh();
        if (op.preVerificationGas > MAX_PRE_VERIFICATION_GAS && maxFeePerGas != 0) revert PreVerificationGasTooHigh();
        uint256 maxCost = (uint256(op.accountGasLimits >> 128) + callGasLimit + op.preVerificationGas) * maxFeePerGas;
        if (t.ext.gasFee < maxCost) revert GasFeeBelowCost();
        if (t.ext.gasFee > _swap.maxGasFee) revert GasFeeAboveCeiling();

        (bool valid, uint256 gas,) = _transact(t, proof, true);
        if (!valid) return SIG_VALIDATION_FAILED;
        // The operation's own gas, into its deposit: the EntryPoint takes the prefund from it right after.
        if (gas != 0) entryPoint.depositTo{value: gas}(address(this));
        // A swap's deadline as validUntil, so that the EntryPoint refuses a late operation; 0 for everything else.
        return uint256(_swap.swaps[t.nullifiers[0]].deadline) << 160;
    }

    /// @notice Execution step of a UserOperation: pays its exit, unless it is held or stopped, or runs its swap. Never
    ///         reverts on a recipient that refuses the BNB or a token transfer that fails: the exit then stays for
    ///         `releaseExit`, and a swap is refunded.
    function execute4337(uint256 exitId) external nonReentrant whenNotPaused {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        if (_swap.swaps[exitId].deadline != 0) return _runSwap(exitId);
        Exit memory e = exits[exitId];
        if (e.amount == 0 || block.timestamp < e.stoppedUntil || block.timestamp < e.payableAt) return;
        delete exits[exitId];
        bool ok;
        if (e.asset == address(0)) (ok,) = e.recipient.call{value: e.amount}("");
        else ok = IERC20(e.asset).trySafeTransfer(e.recipient, e.amount);
        if (!ok) {
            exits[exitId] = e;
            return;
        }
        _booked(exitId, e);
    }

    /// @notice Anyone can add stake for this account in the EntryPoint. Nobody can ever unlock it.
    function addStake(uint32 unstakeDelaySec) external payable {
        entryPoint.addStake{value: msg.value}(unstakeDelaySec);
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    function extDataHash(ExtData memory ext) public pure returns (uint256) {
        return uint256(keccak256(abi.encode(ext))) % NoteHash.FIELD;
    }

    /// @notice The exit fee on `amount` leaving after the gas fee, and what the recipient then receives.
    function exitFeeOf(uint256 amount) public pure returns (uint256 fee, uint256 net) {
        return SwapLib.feeOf(amount);
    }

    /// @notice The swap settings and books: router, paused, max per swap, BNB pending in swaps, and the gas fee's
    ///         ceiling.
    function swapState() external view returns (address, bool, uint256, uint256, uint256) {
        SwapLib.State storage s = _swap;
        return (s.router, s.paused, s.maxSwapIn, s.pendingTotal, s.maxGasFee);
    }

    // ------------------------------------------------------------------
    // Internal
    // ------------------------------------------------------------------

    /// @notice The only path to `verifier.verify`, for every entry point (`transact`, `validateUserOp`). Spend
    ///         authorization rests on its public inputs coming from `_publicInputs(t)` alone: see the invariant there.
    /// @param softProof Report an invalid proof as `valid = false` (ERC-4337 validation) instead of reverting.
    /// @return valid False only when `softProof` and the proof is invalid; nothing was written then.
    /// @return gas The gas fee in wei, out of the BNB leaving, for the caller to hand on.
    /// @return held Whether the exit waits LARGE_EXIT_DELAY.
    function _transact(Transaction memory t, bytes memory proof, bool softProof)
        internal
        returns (bool valid, uint256 gas, bool held)
    {
        uint256 nativeOut = _check(t);

        // The only call to the verifier: its public inputs, the signed digest among them, are built here from `t`.
        // INVARIANT: never a digest from anywhere else. The circuit accepts a signature over any digest; only this
        // digest, computed from `t` (`_publicInputs`), makes the proof an authorization by the notes' owner.
        bytes32[] memory inputs = _publicInputs(t);
        if (softProof) {
            try verifier.verify(proof, inputs) returns (bool ok) {
                if (!ok) return (false, 0, false);
            } catch {
                return (false, 0, false);
            }
        } else if (!verifier.verify(proof, inputs)) {
            revert InvalidProof();
        }
        valid = true;

        for (uint256 i; i < 3; ++i) {
            nullifierSpent[t.nullifiers[i]] = true;
            emit NullifierSpent(t.nullifiers[i]);
        }
        // Both pairs in one pass when the four leaves fit in the current tree; the root between the two is not kept.
        // At a tree's end, one after the other, each announced before the next goes in: a rollover's TreeCompleted then
        // sits after the notes of the tree it completes and before the next tree's, as a scanner of the logs expects.
        bool fit = _twoPairsFit();
        uint32 first;
        uint32 second;
        if (fit) {
            (first, second) = _insertTwoPairs(t.commitments[0], t.commitments[1], t.commitments[2], t.commitments[3]);
        } else {
            first = _insertPair(t.commitments[0], t.commitments[1]);
        }
        emit NoteAdded(first, t.commitments[0], t.ext.ciphertext0);
        emit NoteAdded(first + 1, t.commitments[1], t.ext.ciphertext1);
        if (!fit) second = _appendPair(t.commitments[2], t.commitments[3]);
        emit NoteAdded(second, t.commitments[2], t.ext.ciphertext2);
        emit NoteAdded(second + 1, t.commitments[3], t.ext.ciphertext3);

        gas = t.ext.gasFee;
        bool swap = t.ext.recipient == address(this);
        if (swap) {
            _recordSwap(t, t.exitAsset == address(0) ? nativeOut - gas : t.exitAmount);
        } else if (t.exitAsset != address(0)) {
            held = _tokenExit(t);
        }
        if (nativeOut == 0) return (true, gas, held);
        // The proof shows the spent BNB notes held at least nativeOut, so the backing covers it.
        totalBacking -= nativeOut;
        if (t.exitAsset == address(0) && !swap) held = _nativeExit(t, nativeOut - gas);
        emit VaultUpdated(totalBacking, pendingExitTotal);
    }

    /// @dev Only a non-zero exit ties `exitAsset` to the spent notes (the circuit), so a swap must have one.
    function _recordSwap(Transaction memory t, uint256 amountIn) private {
        if (t.exitAmount == 0) revert ZeroAmount();
        SwapLib.record(_swap, tokenBook, t.nullifiers[0], t.exitAsset, amountIn, t.ext.data);
    }

    /// @dev A swap's execution: its settlement, or its refund if that failed in any way. The library call is a frame of
    ///      its own, so a failure undoes all of it. If the note or the refund then runs out of gas, the whole execution
    ///      reverts and the record stays for `refundSwap`.
    function _runSwap(uint256 id) internal {
        try SwapLib.settle(_swap, tokenConfig, tokenBook, id, entriesPaused) returns (
            address asset, uint256 amount, uint256 stub, uint256 fee
        ) {
            feesAccrued += fee;
            emit SwapLib.SwapSettled(id, _swapNote(stub, amount, asset), asset, amount);
        } catch {
            _refundSwap(id, false);
        }
    }

    function _refundSwap(uint256 id, bool late) internal {
        (address asset, uint256 amount, uint256 stub) = SwapLib.refund(_swap, tokenBook, id, late);
        emit SwapLib.SwapRefunded(id, _swapNote(stub, amount, asset), asset, amount);
    }

    /// @dev Inserts the note a swap ends in. Its ciphertext came with `SwapRecorded`.
    function _swapNote(uint256 stub, uint256 amount, address asset) internal returns (uint256 index) {
        if (asset == address(0)) totalBacking += amount;
        uint256 cm = NoteHash.commitment(hasher, hasher4, stub, amount, asset);
        index = _insertPair(cm, 0);
        emit NoteAdded(index, cm, "");
        emit VaultUpdated(totalBacking, pendingExitTotal);
    }

    /// @dev Every check that needs no proof. Returns the BNB leaving the notes: the fee pair's, and the main pair's
    ///      when it is BNB. A token exit pays its gas, and only its gas, out of the fee pair, so one operation never
    ///      pays out two assets.
    function _check(Transaction memory t) internal view returns (uint256 nativeOut) {
        if (!isKnownRoot(t.root)) revert UnknownRoot();
        uint256[3] memory nf = t.nullifiers;
        if (nf[0] == nf[1] || nf[0] == nf[2] || nf[1] == nf[2]) revert DuplicateNullifier();
        for (uint256 i; i < 3; ++i) {
            if (nullifierSpent[nf[i]]) revert NullifierAlreadySpent();
            if (nf[i] >= NoteHash.FIELD) revert NotAFieldElement();
        }
        for (uint256 i; i < 4; ++i) {
            if (t.commitments[i] >= NoteHash.FIELD) revert NotAFieldElement();
        }
        if (t.exitAmount >= MAX_AMOUNT || t.feeAmount >= MAX_AMOUNT) revert AmountTooLarge();
        nativeOut = t.feeAmount;
        if (t.exitAsset == address(0)) {
            nativeOut += t.exitAmount;
        } else {
            if (!tokenConfig[t.exitAsset].listed) revert TokenNotListed();
            if (t.exitAmount == 0) revert ZeroAmount();
            if (t.feeAmount != t.ext.gasFee) revert FeeAmountNotGasFee();
            if (t.ext.recipient == address(0)) revert ZeroAddress();
        }
        if (t.ext.gasFee > nativeOut) revert FeeExceedsExit();
        if (nativeOut != t.ext.gasFee && t.ext.recipient == address(0)) revert ZeroAddress();
        _checkCiphertext(t.ext.ciphertext0);
        _checkCiphertext(t.ext.ciphertext1);
        _checkCiphertext(t.ext.ciphertext2);
        _checkCiphertext(t.ext.ciphertext3);
    }

    /// @dev Empty, or exactly NOTE_CIPHERTEXT_LENGTH bytes.
    function _checkCiphertext(bytes memory c) private pure {
        if (c.length != 0 && c.length != NOTE_CIPHERTEXT_LENGTH) revert BadCiphertextLength();
    }

    /// @dev Exactly NOTE_CIPHERTEXT_LENGTH bytes: a shield's owner reads its note from its ciphertext alone.
    function _checkShieldCiphertext(uint256 length) private pure {
        if (length != NOTE_CIPHERTEXT_LENGTH) revert BadCiphertextLength();
    }

    /// @dev Records the BNB exit of `out` (after the gas fee): the fee accrues, the net waits for its payout.
    function _nativeExit(Transaction memory t, uint256 out) internal returns (bool held) {
        uint256 fee;
        uint256 net;
        uint64 payableAt = uint64(block.timestamp);
        if (out != 0) {
            (fee, net) = exitFeeOf(out);
            feesAccrued += fee;
            held = AdminLib.nativeHeld(nativeWindow, net, largeExitThreshold);
            if (held) payableAt = uint64(block.timestamp + LARGE_EXIT_DELAY);
            exits[t.nullifiers[0]] = Exit(uint128(net), payableAt, 0, t.ext.recipient, address(0));
            pendingExitTotal += net;
        }
        emit ExitCreated(t.nullifiers[0], t.ext.recipient, net, fee, t.ext.gasFee, payableAt);
    }

    function _tokenExit(Transaction memory t) private returns (bool) {
        return AdminLib.tokenExit(
            tokenConfig, tokenBook, exits, t.nullifiers[0], t.exitAsset, t.exitAmount, t.ext.recipient, t.ext.gasFee
        );
    }

    /// @dev Pays an exit to its recipient; reverts if the recipient refuses the BNB or the token transfer fails. A
    ///      no-op when there is nothing to pay.
    function _payExit(uint256 exitId) internal {
        Exit memory e = exits[exitId];
        if (e.amount == 0) return;
        delete exits[exitId];
        if (e.asset == address(0)) {
            pendingExitTotal -= e.amount;
            _send(e.recipient, e.amount);
        } else {
            tokenBook[e.asset].pendingExits -= e.amount;
            IERC20(e.asset).safeTransfer(e.recipient, e.amount);
        }
        _paid(exitId, e);
    }

    /// @dev Books an exit paid in execution, after its transfer.
    function _booked(uint256 exitId, Exit memory e) internal {
        if (e.asset == address(0)) pendingExitTotal -= e.amount;
        else tokenBook[e.asset].pendingExits -= e.amount;
        _paid(exitId, e);
    }

    function _paid(uint256 exitId, Exit memory e) internal {
        if (e.asset == address(0)) {
            emit ExitPaid(exitId, e.recipient, e.amount);
            emit VaultUpdated(totalBacking, pendingExitTotal);
        } else {
            TokenBook storage b = tokenBook[e.asset];
            emit TokenExitPaid(exitId, e.asset, e.recipient, e.amount);
            emit TokenBookUpdated(e.asset, b.backing, b.pendingExits);
        }
    }

    function _send(address to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert NativeTransferFailed();
    }

    function _listed(address token) internal view returns (TokenConfig storage c) {
        c = tokenConfig[token];
        if (!c.listed) revert TokenNotListed();
    }

    function _setMinShield(uint256 minShield_) internal {
        if (minShield_ > largeExitThreshold) revert MinShieldAboveThreshold();
        minShield = minShield_;
        emit MinShieldSet(minShield_);
    }

    function _register(address owner, uint256 opk, bytes32 viewKey) internal {
        if (opk == 0 || opk >= NoteHash.FIELD) revert NotAFieldElement();
        keysOf[owner] = Keys(opk, viewKey);
        emit KeysRegistered(owner, opk, viewKey);
    }

    /// @dev The circuit's 14 public inputs. The first 12 are `t`'s; the last two are the EIP-712 digest the owner's
    ///      wallet signed, as 128-bit halves (big-endian), which the circuit checks the signature against:
    ///        transaction = keccak256(abi.encode(inputs[0], ..., inputs[11])), every one as uint256, in this order
    ///        digest      = _hashTypedDataV4(keccak256(abi.encode(SPEND_TYPEHASH, transaction)))
    ///      under this vault's domain (its name, version "1", the chain id, the proxy's address).
    ///      INVARIANT: the circuit accepts a signature over any digest. It does not compute the digest, and an ECDSA
    ///      signature can be forged from the wallet's public key alone over a digest the forger cannot choose; with a
    ///      leaked nullifier key, the circuit alone would then prove a spend. Spend authorization holds only because
    ///      the vault computes the digest here, with keccak256, from the very transaction it verifies, under its own
    ///      domain: a forger would need a preimage of that digest. `verifier.verify` must never be called with a digest
    ///      from anywhere else (a caller, the prover, storage): only `_transact` calls it, always with this function's
    ///      output (test/VaultDigestAllEntryPoints.t.sol holds every entry point to that). An upgrade must keep it so.
    ///      Every value is below the field's modulus (`_check`, `extDataHash`, and a known root is a tree node), so the
    ///      verifier sees the same numbers the digest hashes.
    function _publicInputs(Transaction memory t) internal view returns (bytes32[] memory inputs) {
        inputs = new bytes32[](14);
        inputs[0] = bytes32(t.root);
        inputs[1] = bytes32(t.nullifiers[0]);
        inputs[2] = bytes32(t.nullifiers[1]);
        inputs[3] = bytes32(t.nullifiers[2]);
        inputs[4] = bytes32(t.commitments[0]);
        inputs[5] = bytes32(t.commitments[1]);
        inputs[6] = bytes32(t.commitments[2]);
        inputs[7] = bytes32(t.commitments[3]);
        inputs[8] = bytes32(t.exitAmount);
        inputs[9] = bytes32(uint256(uint160(t.exitAsset)));
        inputs[10] = bytes32(t.feeAmount);
        inputs[11] = bytes32(extDataHash(t.ext));
        // abi.encode of 12 uint256 is their 12 words back to back: exactly inputs[0..12) in memory.
        bytes32 transaction;
        assembly ("memory-safe") {
            transaction := keccak256(add(inputs, 0x20), 384)
        }
        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(SPEND_TYPEHASH, transaction)));
        inputs[12] = digest >> 128;
        inputs[13] = bytes32(uint256(uint128(uint256(digest))));
    }
}
