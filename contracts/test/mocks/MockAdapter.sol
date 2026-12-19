// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IVenueAdapter} from "../../src/terminal/IVenueAdapter.sol";
import {MockERC20} from "./MockTokens.sol";

/// @dev A launchpad that pays `rateBps` of the input, minting the token on a buy and paying HYPE it holds on a sale.
contract MockAdapter is IVenueAdapter {
    mapping(address => bool) public listed;
    uint256 public rateBps = 10_000;
    uint256 public threshold = 5_000_000 ether;
    uint256 public windowCap = 25_000_000 ether;
    bool public failing;

    error Failing();
    error BelowMinOut(uint256 out, uint256 minOut);

    function setListed(address token, bool listed_) external {
        listed[token] = listed_;
    }

    function setRate(uint256 rateBps_) external {
        rateBps = rateBps_;
    }

    function setLimits(uint256 threshold_, uint256 windowCap_) external {
        threshold = threshold_;
        windowCap = windowCap_;
    }

    function setFailing(bool failing_) external {
        failing = failing_;
    }

    function listing(address token) external view returns (bool ok, uint256 threshold_, uint256 windowCap_) {
        if (!listed[token]) return (false, 0, 0);
        return (true, threshold, windowCap);
    }

    function swap(address token, bool isBuy, uint256 amountIn, uint256 minOut, address to)
        external
        payable
        returns (uint256 out)
    {
        if (failing) revert Failing();
        out = amountIn * rateBps / 10_000;
        if (out < minOut) revert BelowMinOut(out, minOut);
        if (isBuy) {
            MockERC20(token).mint(to, out);
        } else {
            (bool ok,) = to.call{value: out}("");
            require(ok, "payment refused");
        }
    }

    function quote(address, bool, uint256 amountIn) external view returns (uint256) {
        return amountIn * rateBps / 10_000;
    }

    receive() external payable {}
}
