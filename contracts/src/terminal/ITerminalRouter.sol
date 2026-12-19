// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice What the vault needs of the terminal's router. The vault believes neither answer about what it was paid: it
///         measures its own balance (see SwapLib.settle).
interface ITerminalRouter {
    /// @notice Swaps what the vault just sent (BNB as value, a token by transfer) and pays the vault.
    function swap(address assetIn, uint256 amountIn, address assetOut, uint256 minOut)
        external
        payable
        returns (uint256 out);

    /// @notice Whether a whitelisted launchpad launched `token`, with the limits to list it under.
    function listing(address token) external view returns (bool ok, uint256 threshold, uint256 windowCap);
}
