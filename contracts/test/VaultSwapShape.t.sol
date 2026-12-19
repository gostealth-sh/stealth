// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {SwapLib} from "../src/libraries/SwapLib.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {VaultSwapBase} from "./utils/VaultSwapBase.sol";

/// @notice What the chain shows of a buy, a sale and an unshield, side by side. Everything that tells them apart is pinned here
///         and explained in docs/bnb/trading-terminal.md, "What tells them apart": a new difference must fail this test.
///         This is how the token-send leak of 2026-11-06 was found.
contract VaultSwapShapeTest is VaultSwapBase {
    uint256 constant NOTE = 1_000 ether;
    uint256 constant CIPHERTEXT = 306;

    /// @dev One operation's public shape.
    struct Shape {
        uint256 nullifiers;
        uint256 notes;
        uint256 notesWithCiphertext;
        uint256 largestCiphertext;
        uint256 exitEvents;
        uint256 swapEvents;
        uint256 calldataBytes;
        uint256 gas;
    }

    function _withCiphertexts(PrivateVault.Transaction memory t)
        internal
        pure
        returns (PrivateVault.Transaction memory)
    {
        t.ext.ciphertext0 = new bytes(CIPHERTEXT);
        t.ext.ciphertext1 = new bytes(CIPHERTEXT);
        t.ext.ciphertext2 = new bytes(CIPHERTEXT);
        t.ext.ciphertext3 = new bytes(CIPHERTEXT);
        return t;
    }

    function _shape(PackedUserOperation memory op) internal returns (Shape memory s) {
        vm.recordLogs();
        uint256 g = gasleft();
        _handle(op);
        s.gas = g - gasleft();
        s.calldataBytes = op.signature.length;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != address(vault)) continue;
            bytes32 topic = logs[i].topics[0];
            if (topic == PrivateVault.NullifierSpent.selector) ++s.nullifiers;
            if (topic == PrivateVault.NoteAdded.selector) {
                ++s.notes;
                (, bytes memory c) = abi.decode(logs[i].data, (uint256, bytes));
                if (c.length != 0) ++s.notesWithCiphertext;
                if (c.length > s.largestCiphertext) s.largestCiphertext = c.length;
            }
            if (
                topic == PrivateVault.ExitCreated.selector || topic == PrivateVault.ExitPaid.selector
                    || topic == PrivateVault.TokenExitCreated.selector || topic == PrivateVault.TokenExitPaid.selector
            ) ++s.exitEvents;
            if (
                topic == SwapLib.SwapRecorded.selector || topic == SwapLib.SwapSettled.selector
                    || topic == SwapLib.SwapRefunded.selector
            ) {
                ++s.swapEvents;
            }
        }
    }

    function _order306(address out) internal view returns (SwapLib.SwapOrder memory o) {
        o = _order(out, 1);
        o.ciphertext = new bytes(CIPHERTEXT);
    }

    /// @notice All four spend three notes and create four, with ciphertexts of one length. A swap then adds one more note, whose
    ///         ciphertext it carries in its record, and its own events in place of the exit's.
    function test_theShapeOfEachOperation() public {
        _listAndShield(token, NOTE);
        Shape memory unshieldHype = _shape(_op(_withCiphertexts(_aaTx(100, 1 ether, GAS_FEE, bob))));
        Shape memory unshieldToken = _shape(
            _op(
                _withCiphertexts(
                    VaultFixture.tokenTx(
                        vault,
                        110,
                        address(token),
                        10 ether,
                        GAS_FEE,
                        bob,
                        address(vault),
                        abi.encode(uint256(CALL_GAS))
                    )
                )
            )
        );
        Shape memory buy =
            _shape(_swapOp(_withCiphertexts(_buyTx(120, 1 ether, SWAP_GAS_FEE, _order306(address(token))))));
        Shape memory sell = _shape(
            _swapOp(_withCiphertexts(_sellTx(130, address(token), 10 ether, SWAP_GAS_FEE, _order306(address(0)))))
        );

        Shape[4] memory all = [unshieldHype, unshieldToken, buy, sell];
        for (uint256 i; i < 4; ++i) {
            assertEq(all[i].nullifiers, 3, "three notes spent, as every operation");
            assertEq(all[i].notesWithCiphertext, 4, "four notes created with a ciphertext, as every operation");
            assertEq(all[i].largestCiphertext, CIPHERTEXT, "one length of ciphertext");
        }
        assertEq(unshieldHype.notes, 4);
        assertEq(unshieldToken.notes, 4);
        assertEq(buy.notes, 5, "and the note a swap ends in");
        assertEq(sell.notes, 5);

        assertEq(unshieldHype.exitEvents, 2);
        assertEq(unshieldToken.exitEvents, 2);
        assertEq(unshieldHype.swapEvents, 0);
        assertEq(buy.exitEvents, 0, "a swap is no exit");
        assertEq(sell.exitEvents, 0);
        assertEq(buy.swapEvents, 2, "its record and its end");
        assertEq(sell.swapEvents, 2);

        // The order rides in the calldata, so a swap's is longer by the order: 306 bytes of ciphertext and five words.
        assertGt(buy.calldataBytes, unshieldHype.calldataBytes);
        assertEq(buy.calldataBytes, sell.calldataBytes, "a buy and a sale differ in no length");

        emit log_named_uint("gas, unshield HYPE (mocked proof)", unshieldHype.gas);
        emit log_named_uint("gas, unshield token (mocked proof)", unshieldToken.gas);
        emit log_named_uint("gas, buy (mocked proof)", buy.gas);
        emit log_named_uint("gas, sell (mocked proof)", sell.gas);
    }

    /// @notice A refund and a settlement differ in their end event alone, and in the note's amount and asset, which that event
    ///         names: what a pool paid is public anyway.
    function test_aRefundAndASettlementLookAlikeUpToTheirEnd() public {
        vm.recordLogs();
        _handle(_swapOp(_buyTx(100, 1 ether, SWAP_GAS_FEE, _order306(address(token)))));
        Vm.Log[] memory settled = vm.getRecordedLogs();
        vm.recordLogs();
        SwapLib.SwapOrder memory impossible = _order306(address(token));
        impossible.minOut = 2 ether;
        _handle(_swapOp(_buyTx(110, 1 ether, SWAP_GAS_FEE, impossible)));
        Vm.Log[] memory refunded = vm.getRecordedLogs();
        assertEq(_count(settled, PrivateVault.NoteAdded.selector), _count(refunded, PrivateVault.NoteAdded.selector));
        assertEq(_count(settled, SwapLib.SwapRecorded.selector), _count(refunded, SwapLib.SwapRecorded.selector));
        assertEq(_count(settled, SwapLib.SwapSettled.selector), 1);
        assertEq(_count(refunded, SwapLib.SwapRefunded.selector), 1);
    }

    function _count(Vm.Log[] memory logs, bytes32 topic) internal view returns (uint256 n) {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(vault) && logs[i].topics[0] == topic) ++n;
        }
    }
}
