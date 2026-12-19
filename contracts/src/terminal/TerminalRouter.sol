// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {ITerminalRouter} from "./ITerminalRouter.sol";
import {IVenueAdapter} from "./IVenueAdapter.sol";

/// @notice The vault's way to the launchpads: one adapter per whitelisted launchpad, so a new launchpad needs no vault
///         upgrade. It holds nothing between calls.
/// @dev Behind an ERC-1967 proxy (UUPS), upgradeable, decided on 2026-11-07 (docs/bnb/trading-terminal.md). What a
///      bad router can do is bounded by the vault, not by this contract: the vault requires its own balance of the asset
///      out to grow by at least `minOut` in the same call, so a broken or malicious router can pay no less than the
///      order's minimum, can never keep an input without paying, and never touches notes. A minimum is only as good as the
///      quote it came from, so the app quotes from the pinned adapter and not from here. A bad router can also make the
///      vault list a token that is no launch; token books are separate, so that hurts only holders of such a token. Whoever
///      holds UPGRADER_ROLE can do all of this, within the vault's limits on swaps.
contract TerminalRouter is ITerminalRouter, UUPSUpgradeable, AccessControlUpgradeable {
    using SafeERC20 for IERC20;

    /// @notice May replace the implementation, and grant and revoke this role: the admin cannot make itself one.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice The only address that may swap, and the one every swap pays.
    address public vault;
    IVenueAdapter[] internal _adapters;

    event AdapterAdded(address indexed adapter);
    event AdapterRemoved(address indexed adapter);

    error ZeroAddress();
    error NotVault();
    error NotOneNativeSide();
    error WrongValue();
    error NoAdapter(address token);
    error AdapterAlreadyAdded();
    error AdapterNotFound();

    constructor() {
        _disableInitializers();
    }

    /// @param admin Adds and removes adapters, and grants and revokes its own role.
    /// @param upgrader May replace the implementation.
    function initialize(address vault_, address admin, address upgrader) external initializer {
        if (vault_ == address(0) || admin == address(0) || upgrader == address(0)) revert ZeroAddress();
        __AccessControl_init();
        vault = vault_;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, upgrader);
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
    }

    // ------------------------------------------------------------------
    // Swaps
    // ------------------------------------------------------------------

    /// @notice Swaps what the vault just sent (BNB as value, a token by transfer here) on the token's launchpad, which
    ///         pays the vault directly.
    /// @dev The return value is for information: the vault measures its own balance instead.
    function swap(address assetIn, uint256 amountIn, address assetOut, uint256 minOut)
        external
        payable
        returns (uint256 out)
    {
        address vault_ = vault;
        if (msg.sender != vault_) revert NotVault();
        (address token, bool isBuy) = _side(assetIn, assetOut);
        if (msg.value != (isBuy ? amountIn : 0)) revert WrongValue();
        IVenueAdapter adapter = _require(token);
        if (!isBuy) IERC20(token).safeTransfer(address(adapter), amountIn);
        return adapter.swap{value: msg.value}(token, isBuy, amountIn, minOut, vault_);
    }

    /// @notice What a swap of `amountIn` would pay, fees of the pool included. Not view: it runs the swap and undoes it,
    ///         so call it with `eth_call` only.
    function quote(address assetIn, uint256 amountIn, address assetOut) external returns (uint256 out) {
        (address token, bool isBuy) = _side(assetIn, assetOut);
        return _require(token).quote(token, isBuy, amountIn);
    }

    // ------------------------------------------------------------------
    // Which tokens
    // ------------------------------------------------------------------

    /// @notice The answer of the first adapter that recognises `token`. An adapter whose `listing` reverts recognises
    ///         nothing, and the adapters after it are asked. The `try` does not cover everything: an answer that does
    ///         not decode reverts this call, and an adapter that burns the gas it is given leaves this call a 64th of
    ///         it, which may not be enough to ask the rest. Such an adapter blocks `listing` and `adapterOf` until the
    ///         admin removes it (`removeAdapter`); adapters are the admin's to add.
    function listing(address token) public view returns (bool ok, uint256 threshold, uint256 windowCap) {
        uint256 n = _adapters.length;
        for (uint256 i; i < n; ++i) {
            (ok, threshold, windowCap) = _listing(_adapters[i], token);
            if (ok) return (ok, threshold, windowCap);
        }
        return (false, 0, 0);
    }

    /// @notice The first adapter that recognises `token`, or none. An adapter whose `listing` reverts is skipped; one
    ///         whose answer does not decode, or that burns its gas, is not (see `listing`).
    function adapterOf(address token) public view returns (IVenueAdapter) {
        uint256 n = _adapters.length;
        for (uint256 i; i < n; ++i) {
            (bool ok,,) = _listing(_adapters[i], token);
            if (ok) return _adapters[i];
        }
        return IVenueAdapter(address(0));
    }

    function adapters() external view returns (IVenueAdapter[] memory) {
        return _adapters;
    }

    // ------------------------------------------------------------------
    // Admin
    // ------------------------------------------------------------------

    /// @notice Whitelists a launchpad. Adapters are asked in the order they were added.
    function addAdapter(IVenueAdapter adapter) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (address(adapter) == address(0)) revert ZeroAddress();
        uint256 n = _adapters.length;
        for (uint256 i; i < n; ++i) {
            if (address(_adapters[i]) == address(adapter)) revert AdapterAlreadyAdded();
        }
        _adapters.push(adapter);
        emit AdapterAdded(address(adapter));
    }

    /// @notice Stops new swaps through an adapter. Keeps the order of the others. Notes of its tokens stay spendable,
    ///         by an exit.
    function removeAdapter(IVenueAdapter adapter) external onlyRole(DEFAULT_ADMIN_ROLE) {
        uint256 n = _adapters.length;
        for (uint256 i; i < n; ++i) {
            if (address(_adapters[i]) != address(adapter)) continue;
            for (uint256 j = i; j + 1 < n; ++j) {
                _adapters[j] = _adapters[j + 1];
            }
            _adapters.pop();
            emit AdapterRemoved(address(adapter));
            return;
        }
        revert AdapterNotFound();
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    // ------------------------------------------------------------------
    // Internal
    // ------------------------------------------------------------------

    /// @dev Exactly one side is BNB, address(0): token to token and BNB to BNB are refused.
    function _side(address assetIn, address assetOut) internal pure returns (address token, bool isBuy) {
        isBuy = assetIn == address(0);
        if (isBuy == (assetOut == address(0))) revert NotOneNativeSide();
        token = isBuy ? assetOut : assetIn;
    }

    /// @dev `adapter`'s answer for `token`, or none if its `listing` reverts (the launchpad contract it reads reverting,
    ///      for one). An answer that does not decode reverts here, outside the `catch`.
    function _listing(IVenueAdapter adapter, address token)
        internal
        view
        returns (bool ok, uint256 threshold, uint256 windowCap)
    {
        try adapter.listing(token) returns (bool ok_, uint256 threshold_, uint256 windowCap_) {
            return (ok_, threshold_, windowCap_);
        } catch {
            return (false, 0, 0);
        }
    }

    function _require(address token) internal view returns (IVenueAdapter adapter) {
        adapter = adapterOf(token);
        if (address(adapter) == address(0)) revert NoAdapter(token);
    }
}
