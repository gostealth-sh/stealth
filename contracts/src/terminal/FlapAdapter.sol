// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {
    FlapPoolState,
    FlapTokenState,
    IFlapPortal,
    IFlapTaxTokenV3,
    IPancakeV2Factory,
    IPancakeV2Pair,
    IWBNB
} from "../interfaces/IFlap.sol";
import {IVenueAdapter} from "./IVenueAdapter.sol";

/// @title FlapAdapter
/// @notice Flap's launches (docs/bnb/flap-adapter.md) as the terminal's router sees them: every Tax Token V3 the Portal
///         launched against native BNB. On the bonding curve it trades through the Portal; once the token has migrated,
///         on its PancakeSwap V2 pair against WBNB directly, so a halt of the Portal does not stop it.
///
///         A token counts only if its code is the EIP-1167 clone of the pinned Tax Token V3 implementation and the
///         Portal records it as one (`tokenVersion` 6) quoted in native BNB, on the curve or on the DEX. A copy of the
///         clone code at another address has no record in the Portal.
///
///         The adapter measures what each swap delivers: the token taxes transfers from and to its pools, and a sale
///         into the pair may first sell the token's accrued tax through the same pair. It reverts rather than fill part
///         of the input (a buy that would cross the curve's graduation is refunded in part by the Portal: refused here).
/// @dev Behind an ERC-1967 proxy (UUPS), upgradeable by UPGRADER_ROLE (decided on 2026-12-16). The Portal, the factory,
///      WBNB and the implementation's clone code hash are immutables of the implementation, so an upgrade that changes
///      them is a new implementation, pinned again by the app (`Deployment.adapterImplementations`). It holds nothing
///      between calls and has no state of its own beyond its roles.
contract FlapAdapter is
    IVenueAdapter,
    Initializable,
    AccessControlUpgradeable,
    UUPSUpgradeable,
    ReentrancyGuardTransient
{
    using SafeERC20 for IERC20;

    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice A net exit above 5M (0.5% of a launch's supply of 10^9) is refused or held.
    uint256 public constant LISTING_THRESHOLD = 5_000_000 ether;
    /// @notice Net exits per window above 25M (2.5% of the supply) are refused or held.
    uint256 public constant LISTING_WINDOW_CAP = 25_000_000 ether;

    /// @dev The Portal's `tokenVersion` of a Tax Token V3.
    uint8 internal constant TOKEN_TAXED_V3 = 6;
    /// @dev The Portal's status of a token on its bonding curve, and once on the DEX.
    uint8 internal constant STATUS_CURVE = 1;
    uint8 internal constant STATUS_DEX = 4;
    /// @dev PancakeSwap V2's fee: 0.25% of the input.
    uint256 private constant PAIR_FEE_BPS = 25;
    uint256 private constant BPS = 10_000;

    IFlapPortal public immutable portal;
    IPancakeV2Factory public immutable factory;
    IWBNB public immutable wbnb;
    /// @notice Hash of the 45-byte EIP-1167 clone of the pinned Tax Token V3 implementation.
    bytes32 public immutable launchCodeHash;

    enum Venue {
        None,
        Curve,
        Pair
    }

    error ZeroAddress();
    error NoCode(address account);
    error NotAFlapLaunch(address token);
    error WrongValue();
    error ZeroAmount();
    /// @dev The venue took less than the whole input.
    error IncompleteFill(uint256 amountIn, uint256 spent);
    error BelowMinOut(uint256 out, uint256 minOut);
    /// @dev A buy on the curve this large would reach the graduation and be filled in part.
    error WouldGraduate(uint256 out, uint256 left);
    /// @dev BNB from anyone but the Portal or WBNB.
    error UnexpectedSender(address sender);
    /// @dev Carries a sale's quote out of the frame that ran the token's tax liquidation, which the revert then undoes.
    error SaleQuote(uint256 amountOut);
    error NotSelf();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(IFlapPortal portal_, IPancakeV2Factory factory_, IWBNB wbnb_, address taxTokenImplementation) {
        if (
            address(portal_) == address(0) || address(factory_) == address(0) || address(wbnb_) == address(0)
                || taxTokenImplementation == address(0)
        ) revert ZeroAddress();
        if (address(portal_).code.length == 0) revert NoCode(address(portal_));
        if (address(factory_).code.length == 0) revert NoCode(address(factory_));
        if (address(wbnb_).code.length == 0) revert NoCode(address(wbnb_));
        if (taxTokenImplementation.code.length == 0) revert NoCode(taxTokenImplementation);
        portal = portal_;
        factory = factory_;
        wbnb = wbnb_;
        launchCodeHash = keccak256(
            abi.encodePacked(hex"363d3d373d3d3d363d73", taxTokenImplementation, hex"5af43d82803e903d91602b57fd5bf3")
        );
        _disableInitializers();
    }

    /// @param upgrader Upgrades the adapter, and grants and revokes the upgrader role. No other role exists: the router's
    ///        admin adds and removes the adapter, and the vault's guardian pauses swaps.
    function initialize(address upgrader) external initializer {
        if (upgrader == address(0)) revert ZeroAddress();
        __AccessControl_init();
        _grantRole(UPGRADER_ROLE, upgrader);
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
    }

    // ------------------------------------------------------------------
    // IVenueAdapter
    // ------------------------------------------------------------------

    /// @inheritdoc IVenueAdapter
    function listing(address token) external view returns (bool ok, uint256 threshold, uint256 windowCap) {
        (Venue venue,,) = _venue(token);
        if (venue == Venue.None) return (false, 0, 0);
        return (true, LISTING_THRESHOLD, LISTING_WINDOW_CAP);
    }

    /// @inheritdoc IVenueAdapter
    function swap(address token, bool isBuy, uint256 amountIn, uint256 minOut, address to)
        external
        payable
        nonReentrant
        returns (uint256 out)
    {
        if (msg.value != (isBuy ? amountIn : 0)) revert WrongValue();
        if (amountIn == 0) revert ZeroAmount();
        if (to == address(0)) revert ZeroAddress();
        (Venue venue, IPancakeV2Pair pair, bool tokenIs0) = _venue(token);
        if (venue == Venue.Curve) {
            out = isBuy ? _curveBuy(token, amountIn, minOut, to) : _curveSell(token, amountIn, minOut, to);
        } else if (venue == Venue.Pair) {
            out = isBuy ? _pairBuy(token, pair, tokenIs0, amountIn, to) : _pairSell(token, pair, tokenIs0, amountIn, to);
        } else {
            revert NotAFlapLaunch(token);
        }
        if (out < minOut) revert BelowMinOut(out, minOut);
    }

    /// @inheritdoc IVenueAdapter
    /// @dev On the curve, the Portal's own quote, refused for a buy that would reach the graduation. On the pair, the
    ///      pair's formula with the token's tax. A sale is quoted after what its transfer into the pair does first: the
    ///      token may sell its accrued tax through the pair, or turn tax-free (`_saleQuote`).
    function quote(address token, bool isBuy, uint256 amountIn) external returns (uint256 out) {
        (Venue venue, IPancakeV2Pair pair, bool tokenIs0) = _venue(token);
        if (venue == Venue.Curve) {
            out = portal.quoteExactInput(
                IFlapPortal.QuoteExactInputParams({
                    inputToken: isBuy ? address(0) : token,
                    outputToken: isBuy ? token : address(0),
                    inputAmount: amountIn
                })
            );
            if (isBuy) {
                FlapTokenState memory s = portal.getTokenV8Safe(token);
                uint256 left = s.dexSupplyThresh > s.circulatingSupply ? s.dexSupplyThresh - s.circulatingSupply : 0;
                if (out >= left) revert WouldGraduate(out, left);
            }
        } else if (venue == Venue.Pair) {
            if (isBuy) {
                (uint256 reserveToken, uint256 reserveWbnb) = _reserves(pair, tokenIs0);
                (uint256 buyTax,) = _taxRates(token);
                uint256 gross = _amountOut(amountIn, reserveWbnb, reserveToken);
                out = gross - Math.mulDiv(gross, buyTax, BPS);
            } else {
                out = _saleQuote(token, pair, tokenIs0, amountIn);
            }
        } else {
            revert NotAFlapLaunch(token);
        }
    }

    /// @notice Runs the token's own logic for a transfer into its pair, then quotes the sale on the state that leaves,
    ///         and reverts with the quote, undoing everything. Only `quote` calls it, from this contract.
    /// @dev A transfer of nothing from here to the pair triggers what the sale's transfer would trigger first: the sale
    ///      of the token's accrued tax through this pair (whatever its processor does with it) and the move to tax-free
    ///      once its tax has expired. Rebuilding that logic here would follow the processor's splits; running it does not.
    function quoteSale(address token, IPancakeV2Pair pair, bool tokenIs0, uint256 amountIn) external {
        if (msg.sender != address(this)) revert NotSelf();
        IERC20(token).safeTransfer(address(pair), 0);
        (uint256 reserveToken, uint256 reserveWbnb) = _reserves(pair, tokenIs0);
        (, uint256 sellTax) = _taxRates(token);
        revert SaleQuote(_amountOut(amountIn - Math.mulDiv(amountIn, sellTax, BPS), reserveToken, reserveWbnb));
    }

    // ------------------------------------------------------------------
    // Swaps
    // ------------------------------------------------------------------

    /// @dev The Portal pays the buyer, here, and refunds what the curve did not take: any refund is a partial fill.
    function _curveBuy(address token, uint256 amountIn, uint256 minOut, address to) private returns (uint256 out) {
        uint256 bnbBefore = address(this).balance - amountIn;
        uint256 tokensBefore = IERC20(token).balanceOf(address(this));
        portal.swapExactInput{value: amountIn}(
            IFlapPortal.ExactInputParams({
                inputToken: address(0),
                outputToken: token,
                inputAmount: amountIn,
                minOutputAmount: minOut,
                permitData: ""
            })
        );
        uint256 refunded = address(this).balance - bnbBefore;
        if (refunded != 0) revert IncompleteFill(amountIn, amountIn - refunded);
        out = IERC20(token).balanceOf(address(this)) - tokensBefore;
        IERC20(token).safeTransfer(to, out);
    }

    /// @dev The Portal pulls the tokens with an allowance for exactly this sale, and pays native BNB here.
    function _curveSell(address token, uint256 amountIn, uint256 minOut, address to) private returns (uint256 out) {
        IERC20 t = IERC20(token);
        uint256 bnbBefore = address(this).balance;
        uint256 tokensBefore = t.balanceOf(address(this));
        t.forceApprove(address(portal), amountIn);
        portal.swapExactInput(
            IFlapPortal.ExactInputParams({
                inputToken: token,
                outputToken: address(0),
                inputAmount: amountIn,
                minOutputAmount: minOut,
                permitData: ""
            })
        );
        uint256 spent = tokensBefore - t.balanceOf(address(this));
        if (spent != amountIn) revert IncompleteFill(amountIn, spent);
        t.forceApprove(address(portal), 0);
        out = address(this).balance - bnbBefore;
        Address.sendValue(payable(to), out);
    }

    /// @dev WBNB into the pair, then the pair's output for what it received to `to`, measured there: the token taxes
    ///      transfers out of its pools. A buy moves no token into the pair, so the token liquidates no tax here.
    function _pairBuy(address token, IPancakeV2Pair pair, bool tokenIs0, uint256 amountIn, address to)
        private
        returns (uint256 out)
    {
        wbnb.deposit{value: amountIn}();
        IERC20(address(wbnb)).safeTransfer(address(pair), amountIn);
        (uint256 reserveToken, uint256 reserveWbnb) = _reserves(pair, tokenIs0);
        uint256 received = IERC20(address(wbnb)).balanceOf(address(pair)) - reserveWbnb;
        uint256 gross = _amountOut(received, reserveWbnb, reserveToken);
        uint256 before = IERC20(token).balanceOf(to);
        (uint256 out0, uint256 out1) = tokenIs0 ? (gross, uint256(0)) : (uint256(0), gross);
        pair.swap(out0, out1, to, "");
        out = IERC20(token).balanceOf(to) - before;
    }

    /// @dev The tokens into the pair first: the transfer may sell the token's accrued tax through this pair and takes the
    ///      sale's tax, so the reserves and what the pair received are read after it. The WBNB out comes here, is
    ///      unwrapped and paid to `to`.
    function _pairSell(address token, IPancakeV2Pair pair, bool tokenIs0, uint256 amountIn, address to)
        private
        returns (uint256 out)
    {
        IERC20(token).safeTransfer(address(pair), amountIn);
        (uint256 reserveToken, uint256 reserveWbnb) = _reserves(pair, tokenIs0);
        uint256 received = IERC20(token).balanceOf(address(pair)) - reserveToken;
        uint256 gross = _amountOut(received, reserveToken, reserveWbnb);
        uint256 before = IERC20(address(wbnb)).balanceOf(address(this));
        (uint256 out0, uint256 out1) = tokenIs0 ? (uint256(0), gross) : (gross, uint256(0));
        pair.swap(out0, out1, address(this), "");
        out = IERC20(address(wbnb)).balanceOf(address(this)) - before;
        wbnb.withdraw(out);
        Address.sendValue(payable(to), out);
    }

    // ------------------------------------------------------------------
    // Which tokens
    // ------------------------------------------------------------------

    /// @dev Where `token` trades now, if it is a Flap Tax Token V3 against native BNB: on the curve (the Portal's status
    ///      1, the token's state BondingCurve), or on its PancakeSwap V2 pair against WBNB (status 4, the token listed:
    ///      taxed or tax-free, its main pool that pair). Anything else, a migration under way included, is none. Every
    ///      read that reverts is none.
    function _venue(address token) internal view returns (Venue, IPancakeV2Pair pair, bool tokenIs0) {
        if (token.codehash != launchCodeHash) return (Venue.None, pair, false);
        FlapTokenState memory s;
        try portal.getTokenV8Safe(token) returns (FlapTokenState memory s_) {
            s = s_;
        } catch {
            return (Venue.None, pair, false);
        }
        if (s.tokenVersion != TOKEN_TAXED_V3 || s.quoteTokenAddress != address(0)) return (Venue.None, pair, false);
        FlapPoolState state = IFlapTaxTokenV3(token).state();
        if (s.status == STATUS_CURVE && state == FlapPoolState.BondingCurve) return (Venue.Curve, pair, false);
        if (
            s.status != STATUS_DEX
                || !(state == FlapPoolState.TaxEnforcedAntiFarmer
                    || state == FlapPoolState.TaxEnforced
                    || state == FlapPoolState.TaxFree)
        ) return (Venue.None, pair, false);
        address p = factory.getPair(token, address(wbnb));
        if (
            p == address(0) || IFlapTaxTokenV3(token).mainPool() != p
                || IFlapTaxTokenV3(token).quoteToken() != address(wbnb)
        ) {
            return (Venue.None, pair, false);
        }
        // The factory's pairs hold the lower address as token0.
        return (Venue.Pair, IPancakeV2Pair(p), token < address(wbnb));
    }

    /// @dev `quoteSale`'s answer: its revert carries the quote; any other revert is passed on.
    function _saleQuote(address token, IPancakeV2Pair pair, bool tokenIs0, uint256 amountIn)
        private
        returns (uint256 out)
    {
        try this.quoteSale(token, pair, tokenIs0, amountIn) {}
        catch (bytes memory reason) {
            if (reason.length != 36 || bytes4(reason) != SaleQuote.selector) {
                assembly ("memory-safe") {
                    revert(add(reason, 32), mload(reason))
                }
            }
            assembly ("memory-safe") {
                out := mload(add(reason, 36))
            }
        }
    }

    /// @dev The token's tax on a buy and on a sale, in basis points, as its transfers from and to the pair apply them:
    ///      none once tax-free.
    function _taxRates(address token) private view returns (uint256 buyTax, uint256 sellTax) {
        if (IFlapTaxTokenV3(token).state() == FlapPoolState.TaxFree) return (0, 0);
        return (IFlapTaxTokenV3(token).buyTaxRate(), IFlapTaxTokenV3(token).sellTaxRate());
    }

    function _reserves(IPancakeV2Pair pair, bool tokenIs0)
        private
        view
        returns (uint256 reserveToken, uint256 reserveWbnb)
    {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        (reserveToken, reserveWbnb) = tokenIs0 ? (uint256(r0), uint256(r1)) : (uint256(r1), uint256(r0));
    }

    /// @dev PancakeSwap V2's `getAmountOut`: what the pair gives for `amountIn`, its 0.25% fee taken.
    function _amountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) private pure returns (uint256) {
        if (amountIn == 0 || reserveIn == 0 || reserveOut == 0) return 0;
        uint256 inWithFee = amountIn * (BPS - PAIR_FEE_BPS);
        return Math.mulDiv(inWithFee, reserveOut, reserveIn * BPS + inWithFee);
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    /// @dev The Portal pays sales and refunds here, and WBNB pays unwrapped BNB.
    receive() external payable {
        if (msg.sender != address(portal) && msg.sender != address(wbnb)) revert UnexpectedSender(msg.sender);
    }
}
