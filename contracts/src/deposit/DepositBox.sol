// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice What a private deposit address becomes once funds there are completed or refunded: it hands its whole
///         balance to the factory that deployed it, at deployment and whenever the factory asks again. An ERC-20 sent
///         here by mistake leaves only where the factory sends it.
/// @dev Deployed only by DepositFactory with CREATE2. It takes no constructor argument, so its init code is one constant
///      and a deposit address depends only on the factory, the deposit's salt and this init code. The factory refuses an
///      upgrade whose implementation names another init code hash (DepositFactory._authorizeUpgrade), so its logic can
///      change without moving the addresses already given out. The box decides nothing; the factory does.
contract DepositBox {
    using SafeERC20 for IERC20;

    address private immutable factory;

    error NotFactory();
    error SweepFailed();

    constructor() {
        factory = msg.sender;
        _sweep(msg.sender);
    }

    /// @notice Funds sent after deployment wait here too.
    receive() external payable {}

    function sweep() external {
        if (msg.sender != factory) revert NotFactory();
        _sweep(msg.sender);
    }

    /// @notice Sends this box's whole balance of `token` to `to`, the factory's choice.
    /// @return amount What the box held.
    function sweepToken(address token, address to) external returns (uint256 amount) {
        if (msg.sender != factory) revert NotFactory();
        amount = IERC20(token).balanceOf(address(this));
        if (amount != 0) IERC20(token).safeTransfer(to, amount);
    }

    function _sweep(address to) private {
        uint256 balance = address(this).balance;
        if (balance == 0) return;
        (bool ok,) = to.call{value: balance}("");
        if (!ok) revert SweepFailed();
    }
}
