// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {AdminLib} from "../src/libraries/AdminLib.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";

/// @notice BNB exits paid at once are capped per TOKEN_WINDOW, as a token's are: one that would go above the window's
///         cap waits LARGE_EXIT_DELAY, where the guardian can stop it, even below the large-exit threshold. A broken
///         verifier could otherwise empty the BNB backing with many exits just under the threshold (review of
///         2026-12-15, finding 5).
contract VaultNativeWindowTest is VaultTestBase {
    uint256 constant CAP = 25 ether;

    function setUp() public override {
        super.setUp();
        vault.setNativeLimits(THRESHOLD, CAP);
        _shield(500 ether);
    }

    function test_exitsUnderTheThresholdWaitOnceTheWindowIsFull() public {
        // Three exits of 9.9 BNB net each are paid at once: 29.7 would pass the 25 BNB cap, so the third waits.
        vault.transact(_directTx(5, 10 ether, 0, bob), "");
        vault.transact(_directTx(8, 10 ether, 0, bob), "");
        assertEq(bob.balance, 2 * _net(10 ether, 0), "two paid at once");
        vault.transact(_directTx(11, 10 ether, 0, bob), "");
        assertEq(bob.balance, 2 * _net(10 ether, 0), "the third waits");
        assertEq(_exit(11).payableAt, block.timestamp + vault.LARGE_EXIT_DELAY());
        (, uint256 out, uint256 cap) = vault.nativeWindow();
        assertEq(out, 2 * _net(10 ether, 0), "a held exit does not count in the window");
        assertEq(cap, CAP);

        // A smaller one still fits what is left of the window.
        vault.transact(_directTx(14, 5 ether, 0, alice), "");
        assertEq(alice.balance, _net(5 ether, 0), "paid at once within the cap");
    }

    function test_theWindowOpensAgainAfterADay() public {
        vault.transact(_directTx(5, 10 ether, 0, bob), "");
        vault.transact(_directTx(8, 10 ether, 0, bob), "");
        vault.transact(_directTx(11, 10 ether, 0, bob), "");
        assertEq(bob.balance, 2 * _net(10 ether, 0));

        vm.warp(block.timestamp + vault.TOKEN_WINDOW());
        vault.transact(_directTx(14, 10 ether, 0, alice), "");
        assertEq(alice.balance, _net(10 ether, 0), "a new window");
        (uint64 start, uint256 out,) = vault.nativeWindow();
        assertEq(start, block.timestamp);
        assertEq(out, _net(10 ether, 0));
    }

    function test_theLimitsStayInTheirRange() public {
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        vault.setNativeLimits(THRESHOLD, THRESHOLD - 1);
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        vault.setNativeLimits(THRESHOLD, AdminLib.MAX_LARGE_EXIT_THRESHOLD + 1);
        vm.expectEmit(address(vault));
        emit PrivateVault.NativeLimitsSet(THRESHOLD, THRESHOLD);
        vault.setNativeLimits(THRESHOLD, THRESHOLD);
        (,, uint256 cap) = vault.nativeWindow();
        assertEq(cap, THRESHOLD);

        vm.prank(bob);
        vm.expectRevert();
        vault.setNativeLimits(THRESHOLD, CAP);
    }

    /// @notice `initialize` sets the cap with the threshold, under the same rule.
    function test_initializeSetsTheCap() public {
        address impl = _implementation();
        vm.expectRevert(PrivateVault.ThresholdOutOfRange.selector);
        new ERC1967Proxy(
            impl, abi.encodeCall(PrivateVault.initialize, (THRESHOLD, THRESHOLD - 1, collector, bob, bob, bob, 0))
        );
        PrivateVault v = PrivateVault(
            payable(new ERC1967Proxy(
                    impl, abi.encodeCall(PrivateVault.initialize, (THRESHOLD, 70 ether, collector, bob, bob, bob, 0))
                ))
        );
        (,, uint256 cap) = v.nativeWindow();
        assertEq(cap, 70 ether);
        assertEq(v.largeExitThreshold(), THRESHOLD);
    }

    function _implementation() internal view returns (address) {
        return address(
            uint160(
                uint256(vm.load(address(vault), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc))
            )
        );
    }
}
