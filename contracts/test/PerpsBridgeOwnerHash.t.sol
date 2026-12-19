// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {PerpsBridge} from "../src/perps/PerpsBridge.sol";
import {MockERC20} from "./mocks/MockTokens.sol";
import {PerpsFixture} from "./utils/PerpsFixture.sol";

/// @notice A box names its owner only as `ownerHash = keccak256(abi.encode(owner, ownerSalt))`: the perps address is
///         not in the calldata of a box's closing, which shields the note, and only a sweep, which must reveal the
///         owner and the salt, names it.
contract PerpsBridgeOwnerHashTest is PerpsFixture {
    function _contains(bytes memory haystack, bytes memory needle) internal pure returns (bool) {
        if (needle.length > haystack.length) return false;
        for (uint256 i; i + needle.length <= haystack.length; ++i) {
            bool same = true;
            for (uint256 j; j < needle.length; ++j) {
                if (haystack[i + j] != needle[j]) {
                    same = false;
                    break;
                }
            }
            if (same) return true;
        }
        return false;
    }

    /// @notice An In box's `complete` shields the note in the same transaction and does not name the perps address.
    function test_completeDoesNotRevealThePerpsAddress() public {
        PerpsBridge.In memory i = _in(address(0), 0.05 ether, 0.0002 ether);
        _give(bridge.inAddress(i), address(0), 0.06 ether);
        bytes memory callData = abi.encodeCall(PerpsBridge.complete, (i, ciphertext));

        vm.recordLogs();
        vm.prank(keeper);
        (bool ok,) = address(bridge).call(callData);
        assertTrue(ok, "completed");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool shielded;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter == address(vault) && logs[k].topics[0] == PrivateVault.Shielded.selector) {
                shielded = true;
            }
            for (uint256 t; t < logs[k].topics.length; ++t) {
                assertTrue(logs[k].topics[t] != bytes32(uint256(uint160(perps))), "an event names the perps address");
            }
            assertFalse(_contains(logs[k].data, abi.encode(perps)), "an event names the perps address");
        }
        assertTrue(shielded, "the same transaction shields the note");
        assertFalse(_contains(callData, abi.encode(perps)), "the completing calldata names the Hyperliquid address");
    }

    /// @notice An Out box's `send` does not name it either; its Relay call, bound by `callHash`, is in the same calldata.
    function test_sendDoesNotRevealThePerpsAddress() public view {
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.0002 ether);
        bytes memory callData = abi.encodeCall(PerpsBridge.send, (o, _nativeCall(), ciphertext));
        assertFalse(_contains(callData, abi.encode(perps)), "the sending calldata names the Hyperliquid address");
    }

    function test_theOwnerHashIsTheOwnerAndTheSalt() public view {
        assertEq(bridge.ownerHashOf(perps, OWNER_SALT), keccak256(abi.encode(perps, OWNER_SALT)));
        assertEq(_in(address(0), 1 ether, 0).ownerHash, bridge.ownerHashOf(perps, OWNER_SALT));
        assertEq(_nativeOut(0.1 ether, 0).ownerHash, bridge.ownerHashOf(perps, OWNER_SALT));
    }

    /// @notice A sweep must name the owner and the salt the box was made for: another owner, or the right owner with
    ///         another salt, is refused, so nobody can redirect a box's assets.
    function test_aSweepNeedsTheOwnerAndTheSalt() public {
        MockERC20 other = new MockERC20();
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0.01 ether);
        other.mint(bridge.inAddress(i), 5e18);
        PerpsBridge.Out memory o = _nativeOut(0.1 ether, 0.001 ether);
        other.mint(bridge.outAddress(o), 3e18);

        vm.startPrank(stranger);
        vm.expectRevert(PerpsBridge.WrongOwner.selector);
        bridge.sweepIn(i, address(other), stranger, OWNER_SALT);
        vm.expectRevert(PerpsBridge.WrongOwner.selector);
        bridge.sweepIn(i, address(other), perps, bytes32(uint256(OWNER_SALT) + 1));
        vm.expectRevert(PerpsBridge.WrongOwner.selector);
        bridge.sweepOut(o, address(other), stranger, OWNER_SALT);
        vm.expectRevert(PerpsBridge.WrongOwner.selector);
        bridge.sweepOut(o, address(other), perps, bytes32(0));

        assertEq(bridge.sweepIn(i, address(other), perps, OWNER_SALT), 5e18);
        assertEq(bridge.sweepOut(o, address(other), perps, OWNER_SALT), 3e18);
        vm.stopPrank();
        assertEq(other.balanceOf(perps), 8e18);
        assertEq(other.balanceOf(stranger), 0);
    }

    function test_aBoxNeedsAnOwnerHash() public {
        PerpsBridge.In memory i = _in(address(0), 1 ether, 0);
        i.ownerHash = bytes32(0);
        vm.expectRevert(PerpsBridge.NoOwner.selector);
        bridge.inAddress(i);
    }
}
