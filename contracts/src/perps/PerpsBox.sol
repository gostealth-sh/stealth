// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice What a perps transfer's address becomes once its bridge acts on it: it hands its whole balance of the asset
///         the bridge names to the bridge, and does nothing else.
/// @dev Deployed only by PerpsBridge, with CREATE2. It takes no constructor argument, so its init code is one constant
///      and a box's address depends only on the bridge's proxy and the transfer's salt: the bridge's logic can change
///      without moving the addresses already given out. The box decides nothing; the bridge does. Unlike DepositBox it
///      takes nothing at deployment: a box may hold BNB and tokens, and the bridge asks for one asset at a time.
contract PerpsBox {
    using SafeERC20 for IERC20;

    address private immutable bridge;

    error NotBridge();
    error SweepFailed();

    constructor() {
        bridge = msg.sender;
    }

    /// @notice BNB sent here, by a vault exit or anyone, waits for the bridge.
    receive() external payable {}

    /// @notice Sends this box's whole balance of `asset` (address(0) for BNB) to the bridge. Nothing to send is not an
    ///         error: the bridge measures what arrived.
    function sweep(address asset) external {
        if (msg.sender != bridge) revert NotBridge();
        if (asset == address(0)) {
            uint256 balance = address(this).balance;
            if (balance == 0) return;
            (bool ok,) = bridge.call{value: balance}("");
            if (!ok) revert SweepFailed();
        } else {
            uint256 balance = IERC20(asset).balanceOf(address(this));
            if (balance != 0) IERC20(asset).safeTransfer(bridge, balance);
        }
    }
}
