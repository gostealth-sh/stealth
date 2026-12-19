// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice One launchpad, as the terminal's router sees it. An adapter holds nothing between calls and answers only for
///         its own launchpad's tokens.
interface IVenueAdapter {
    /// @notice Whether this launchpad provably launched `token` and it can trade now, with the limits it would be listed
    ///         under: a net exit above `threshold` is refused or held, and `windowCap` caps net exits per window.
    function listing(address token) external view returns (bool ok, uint256 threshold, uint256 windowCap);

    /// @notice Swaps `amountIn` it already holds (BNB as msg.value) and sends the output to `to`. Reverts rather than
    ///         fill part of the input or pay less than `minOut`.
    function swap(address token, bool isBuy, uint256 amountIn, uint256 minOut, address to)
        external
        payable
        returns (uint256 out);

    /// @notice What `swap` would pay. Not view: it runs the swap and undoes it, so call it with `eth_call` only.
    function quote(address token, bool isBuy, uint256 amountIn) external returns (uint256 out);
}
