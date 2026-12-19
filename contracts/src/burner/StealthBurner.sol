// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {FlapPoolState, IFlapTaxTokenV3, IPancakeV2Factory, IPancakeV2Pair, IWBNB} from "../interfaces/IFlap.sol";

/// @title StealthBurner
/// @notice The one contract that buys STEALTH: it receives BNB (the burn half from FeeCollector, the perps builder fee),
///         buys STEALTH on its PancakeSwap V2 pair against WBNB once the token has left Flap's bonding curve, and burns
///         it by sending it to the dead address. STEALTH has no `burn`: the tokens leave circulation for good, and its
///         `totalSupply` does not fall.
///
///         Only the keeper may buy, so nobody can push the price and make this contract buy in the same transaction;
///         the keeper names the least STEALTH per BNB it accepts, from the pair's recent average price. Whoever holds
///         the keeper's key, the limits hold:
///
///         - each buy spends at most MAX_BUY, at most one buy per BUY_INTERVAL, at most WINDOW_CAP per WINDOW;
///         - no buy while STEALTH is on the bonding curve or migrating: the BNB waits here until it is on the pair;
///         - a size that would deliver less than the keeper's minimum is halved, over at most MAX_HALVINGS sizes;
///         - the guardian can pause buying.
///
///         No function pays out the BNB held here, short of an upgrade by UPGRADER_ROLE: it only buys STEALTH, which is
///         only burned. `burnHeld` (anyone) burns STEALTH sent here directly.
/// @dev Behind an ERC-1967 proxy. The token, its pair and WBNB are immutables of the implementation, checked in its
///      constructor, so an upgrade that changes them is a new implementation checked again. Its own state lives in an
///      ERC-7201 namespace.
contract StealthBurner is Initializable, AccessControlUpgradeable, UUPSUpgradeable, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    /// @notice Pauses and resumes buying.
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    /// @notice Buys, naming the least STEALTH per BNB it accepts.
    bytes32 public constant KEEPER_ROLE = keccak256("KEEPER_ROLE");
    /// @notice Replaces the implementation, and grants and revokes this role: the admin cannot make itself an upgrader.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The most BNB one buy spends.
    uint256 public constant MAX_BUY = 0.07 ether;
    /// @notice The most BNB spent on buys per WINDOW.
    uint256 public constant WINDOW_CAP = 1.4 ether;
    /// @notice The fixed window WINDOW_CAP applies to.
    uint256 public constant WINDOW = 24 hours;
    /// @notice At most one buy per interval.
    uint256 public constant BUY_INTERVAL = 12 seconds;
    /// @notice Where bought STEALTH goes: the address Flap itself burns to.
    address public constant BURN_ADDRESS = 0x000000000000000000000000000000000000dEaD;

    /// @dev PancakeSwap V2's swap fee, 0.25%: the pair keeps 25 of every 10,000 units in.
    uint256 private constant PAIR_FEE_BPS = 25;
    uint256 private constant BPS = 10_000;
    /// @dev The most sizes tried for a buy that would deliver less than the minimum, halving between them: the first
    ///      size and up to MAX_HALVINGS - 1 halvings.
    uint256 private constant MAX_HALVINGS = 8;

    /// @notice STEALTH.
    IERC20 public immutable token;
    /// @notice STEALTH's PancakeSwap V2 pair against WBNB: the token's main pool.
    IPancakeV2Pair public immutable pair;
    IWBNB public immutable wbnb;
    bool private immutable _tokenIsToken0;

    /// @custom:storage-location erc7201:stealth.storage.StealthBurner
    struct BurnerStorage {
        uint256 lastBuyAt;
        uint256 windowStart;
        uint256 windowSpent;
        uint256 totalBurned;
        bool buyingPaused;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("stealth.storage.StealthBurner")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant BURNER_STORAGE = 0x41f22ac434796800ad9f73dd99d415937b4378439e6730b1ad42d46dfc9d2e00;

    /// @notice A buy: BNB spent and the STEALTH it bought, burned.
    event Burned(uint256 bnbSpent, uint256 tokensBurned);
    /// @notice STEALTH sent to this contract directly, not bought, and burned by `burnHeld`.
    event HeldBurned(uint256 amount);
    event BuyingPaused(address indexed by, bool paused);

    error NotAFlapPair();
    error ZeroAddress();
    error ZeroMinPrice();
    /// @dev The pair delivered less STEALTH than the buy was sized for: the token taxed it differently than it says.
    error ShortDelivery(uint256 received, uint256 minOut);

    /// @dev `token_` is quoted in `wbnb_`, and its main pool is the pair `factory` holds for the two.
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(IPancakeV2Factory factory, IWBNB wbnb_, address token_) {
        if (address(factory) == address(0) || address(wbnb_) == address(0) || token_ == address(0)) {
            revert ZeroAddress();
        }
        IFlapTaxTokenV3 t = IFlapTaxTokenV3(token_);
        address p = factory.getPair(token_, address(wbnb_));
        if (p == address(0) || t.quoteToken() != address(wbnb_) || t.mainPool() != p) revert NotAFlapPair();
        IPancakeV2Pair pp = IPancakeV2Pair(p);
        if (pp.factory() != address(factory)) revert NotAFlapPair();
        address t0 = pp.token0();
        address t1 = pp.token1();
        if (!((t0 == token_ && t1 == address(wbnb_)) || (t0 == address(wbnb_) && t1 == token_))) revert NotAFlapPair();
        token = IERC20(token_);
        pair = pp;
        wbnb = wbnb_;
        _tokenIsToken0 = t0 == token_;
        _disableInitializers();
    }

    /// @param admin Grants and revokes the admin, guardian and keeper roles.
    /// @param upgrader Upgrades the contract, and grants and revokes the upgrader role.
    /// @param guardian Pauses and resumes buying.
    /// @param keeper Buys.
    function initialize(address admin, address upgrader, address guardian, address keeper) external initializer {
        if (admin == address(0) || upgrader == address(0) || guardian == address(0) || keeper == address(0)) {
            revert ZeroAddress();
        }
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, upgrader);
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
        _grantRole(GUARDIAN_ROLE, guardian);
        _grantRole(KEEPER_ROLE, keeper);
    }

    // ------------------------------------------------------------------
    // State
    // ------------------------------------------------------------------

    /// @notice When the latest buy was made.
    function lastBuyAt() external view returns (uint256) {
        return _burner().lastBuyAt;
    }

    /// @notice When the current window started.
    function windowStart() external view returns (uint256) {
        return _burner().windowStart;
    }

    /// @notice The BNB spent on buys in the current window.
    function windowSpent() external view returns (uint256) {
        return _burner().windowSpent;
    }

    /// @notice STEALTH burned through this contract, bought or held.
    function totalBurned() external view returns (uint256) {
        return _burner().totalBurned;
    }

    /// @notice While true, `buy` does not buy.
    function buyingPaused() external view returns (bool) {
        return _burner().buyingPaused;
    }

    // ------------------------------------------------------------------
    // Guardian and upgrader
    // ------------------------------------------------------------------

    /// @notice Stops or resumes buying. The BNB held waits.
    function setBuyingPaused(bool paused) external onlyRole(GUARDIAN_ROLE) {
        _burner().buyingPaused = paused;
        emit BuyingPaused(msg.sender, paused);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    // ------------------------------------------------------------------
    // Buy and burn
    // ------------------------------------------------------------------

    /// @notice Buys STEALTH with the BNB held, within the limits, and burns it. Returns zeros, without reverting, when
    ///         no buy fits: paused, too soon after the last buy, STEALTH not on its pair yet, the window spent, or no
    ///         size that delivers at `minPrice` or better.
    /// @param minPrice The least STEALTH delivered per BNB spent that the keeper accepts, 1e18 scale, after the pair's
    ///        fee and STEALTH's buy tax.
    function buy(uint256 minPrice)
        external
        onlyRole(KEEPER_ROLE)
        nonReentrant
        returns (uint256 spent, uint256 tokensBurned)
    {
        if (minPrice == 0) revert ZeroMinPrice();
        BurnerStorage storage $ = _burner();
        uint256 bnb = address(this).balance;
        if (bnb == 0 || $.buyingPaused || block.timestamp < $.lastBuyAt + BUY_INTERVAL || !tradable()) {
            return (0, 0);
        }
        if (block.timestamp >= $.windowStart + WINDOW) {
            $.windowStart = block.timestamp;
            $.windowSpent = 0;
        }
        uint256 room = WINDOW_CAP - $.windowSpent;
        if (bnb > room) bnb = room;
        if (bnb > MAX_BUY) bnb = MAX_BUY;

        (uint256 reserveToken, uint256 reserveWbnb) = _reserves();
        uint256 taxBps = IFlapTaxTokenV3(address(token)).buyTaxRate();
        uint256 grossOut;
        uint256 minOut;
        spent = bnb;
        for (uint256 i; i < MAX_HALVINGS && spent != 0; ++i) {
            grossOut = _amountOut(spent, reserveWbnb, reserveToken);
            minOut = Math.mulDiv(spent, minPrice, 1e18);
            if (minOut != 0 && grossOut - Math.mulDiv(grossOut, taxBps, BPS) >= minOut) break;
            spent /= 2;
            grossOut = 0;
        }
        if (grossOut == 0) return (0, 0);

        // The buy's books, before any value moves.
        $.lastBuyAt = block.timestamp;
        $.windowSpent += spent;

        uint256 before = token.balanceOf(address(this));
        wbnb.deposit{value: spent}();
        IERC20(address(wbnb)).safeTransfer(address(pair), spent);
        (uint256 out0, uint256 out1) = _tokenIsToken0 ? (grossOut, uint256(0)) : (uint256(0), grossOut);
        pair.swap(out0, out1, address(this), "");
        tokensBurned = token.balanceOf(address(this)) - before;
        if (tokensBurned < minOut) revert ShortDelivery(tokensBurned, minOut);

        $.totalBurned += tokensBurned;
        token.safeTransfer(BURN_ADDRESS, tokensBurned);
        emit Burned(spent, tokensBurned);
    }

    /// @notice Burns the STEALTH this contract holds, sent to it directly rather than bought. Anyone may call it.
    /// @return amount The STEALTH burned (0 when none is held).
    function burnHeld() external nonReentrant returns (uint256 amount) {
        amount = token.balanceOf(address(this));
        if (amount == 0) return 0;
        _burner().totalBurned += amount;
        token.safeTransfer(BURN_ADDRESS, amount);
        emit HeldBurned(amount);
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    /// @notice Whether STEALTH trades on its pair: it has left the bonding curve and the pair holds both sides.
    function tradable() public view returns (bool) {
        FlapPoolState s = IFlapTaxTokenV3(address(token)).state();
        if (s == FlapPoolState.BondingCurve || s == FlapPoolState.Migrating) return false;
        (uint256 reserveToken, uint256 reserveWbnb) = _reserves();
        return reserveToken != 0 && reserveWbnb != 0;
    }

    /// @notice STEALTH per BNB, 1e18 scale, at the pair's reserves, before the pair's fee and the buy tax. Zero while the
    ///         pair is empty.
    function spotPrice() external view returns (uint256) {
        (uint256 reserveToken, uint256 reserveWbnb) = _reserves();
        if (reserveWbnb == 0) return 0;
        return Math.mulDiv(reserveToken, 1e18, reserveWbnb);
    }

    /// @notice What a buy of `bnbIn` would deliver here now: STEALTH out of the pair after its fee, less the buy tax.
    function quote(uint256 bnbIn) external view returns (uint256) {
        (uint256 reserveToken, uint256 reserveWbnb) = _reserves();
        uint256 grossOut = _amountOut(bnbIn, reserveWbnb, reserveToken);
        return grossOut - Math.mulDiv(grossOut, IFlapTaxTokenV3(address(token)).buyTaxRate(), BPS);
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    function _burner() private pure returns (BurnerStorage storage $) {
        assembly ("memory-safe") {
            $.slot := BURNER_STORAGE
        }
    }

    function _reserves() private view returns (uint256 reserveToken, uint256 reserveWbnb) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        (reserveToken, reserveWbnb) = _tokenIsToken0 ? (uint256(r0), uint256(r1)) : (uint256(r1), uint256(r0));
    }

    /// @dev PancakeSwap V2's `getAmountOut`: what the pair gives for `amountIn`, its 0.25% fee taken.
    function _amountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) private pure returns (uint256) {
        if (amountIn == 0 || reserveIn == 0 || reserveOut == 0) return 0;
        uint256 inWithFee = amountIn * (BPS - PAIR_FEE_BPS);
        return Math.mulDiv(inWithFee, reserveOut, reserveIn * BPS + inWithFee);
    }

    receive() external payable {}
}
