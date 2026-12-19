// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {VaultFixture, FIELD} from "./utils/VaultFixture.sol";
import {VaultTestBase} from "./utils/VaultTestBase.sol";
import {BlocklistToken, FalseReturningToken, FeeOnTransferToken, MockERC20} from "./mocks/MockTokens.sol";

/// @notice Listed ERC-20 tokens beside HYPE: listing, limits and roles, token shields, token exits with their fee to
///         the team, the threshold and the 24-hour window cap, the guardian's stop, payouts a token refuses, and the
///         rule that a token operation pays its gas, and only its gas, in HYPE out of the fee note. Proofs are mocked.
contract VaultTokenTest is VaultTestBase {
    uint256 constant T_THRESHOLD = 100e18;
    uint256 constant T_CAP = 300e18;
    uint256 constant T_NOTE = 1_000e18;

    MockERC20 token;
    address team = makeAddr("team");

    function setUp() public override {
        super.setUp();
        token = new MockERC20();
        vault.listToken(address(token), T_THRESHOLD, T_CAP);
        vault.setTokenFeeRecipient(team);
        _shieldToken(token, T_NOTE);
    }

    // --------------------------------------------------------------
    // Helpers
    // --------------------------------------------------------------

    function _shieldToken(MockERC20 t, uint256 amount) internal returns (uint32) {
        t.mint(address(this), amount);
        t.approve(address(vault), amount);
        return vault.shieldToken(address(t), amount, 456, VaultFixture.noteCiphertext());
    }

    function _tokenDirect(uint256 nf, uint256 amount, address recipient)
        internal
        view
        returns (PrivateVault.Transaction memory)
    {
        return VaultFixture.tokenTx(vault, nf, address(token), amount, 0, recipient, address(0), "");
    }

    function _tokenAa(address t, uint256 nf, uint256 amount, uint256 gasFee, address recipient)
        internal
        view
        returns (PrivateVault.Transaction memory)
    {
        return VaultFixture.tokenTx(
            vault, nf, t, amount, gasFee, recipient, address(vault), abi.encode(uint256(CALL_GAS))
        );
    }

    function _book(address t) internal view returns (PrivateVault.TokenBook memory b) {
        (b.backing, b.pendingExits, b.feesAccrued, b.windowStart, b.windowOut, b.pendingSwaps) = vault.tokenBook(t);
    }

    function _config(address t) internal view returns (PrivateVault.TokenConfig memory c) {
        (c.listed, c.entriesPaused, c.largeExitThreshold, c.windowCap, c.minShield) = vault.tokenConfig(t);
    }

    /// @dev Every unit of the token the vault holds backs a note, is reserved for an exit, or is a fee for the team.
    function _assertTokenAccounting(address t) internal view {
        PrivateVault.TokenBook memory b = _book(t);
        assertEq(
            IERC20(t).balanceOf(address(vault)),
            b.backing + b.pendingExits + b.feesAccrued,
            "token balance == backing + pending exits + fees"
        );
    }

    function _netOf(uint256 amount) internal view returns (uint256 net) {
        (, net) = vault.exitFeeOf(amount);
    }

    function _feeOf(uint256 amount) internal view returns (uint256 fee) {
        (fee,) = vault.exitFeeOf(amount);
    }

    /// @dev The `success` flag of the last UserOperationEvent recorded.
    function _opSucceeded() internal view returns (bool success) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(entryPoint) && logs[i].topics[0] == UserOperationEvent.selector) {
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                found = true;
            }
        }
        assertTrue(found, "no UserOperationEvent");
    }

    // --------------------------------------------------------------
    // Listing, limits and roles
    // --------------------------------------------------------------

    function test_listTokenSetsItsConfig() public {
        MockERC20 other = new MockERC20();
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenListed(address(other), 5e18, 7e18);
        vault.listToken(address(other), 5e18, 7e18);
        PrivateVault.TokenConfig memory c = _config(address(other));
        assertTrue(c.listed);
        assertFalse(c.entriesPaused);
        assertEq(c.largeExitThreshold, 5e18);
        assertEq(c.windowCap, 7e18);

        vm.expectRevert(PrivateVault.TokenAlreadyListed.selector);
        vault.listToken(address(other), 1, 1);
        // Limits that make no sense are refused: a zero threshold, or a window cap below the threshold.
        MockERC20 third = new MockERC20();
        vm.expectRevert(PrivateVault.TokenLimitsOutOfRange.selector);
        vault.listToken(address(third), 0, 1e18);
        vm.expectRevert(PrivateVault.TokenLimitsOutOfRange.selector);
        vault.listToken(address(third), 2e18, 1e18);
        vault.listToken(address(third), 1e18, 1e18);
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        vault.listToken(address(0), 1, 1);
        vm.expectRevert(PrivateVault.NotAToken.selector);
        vault.listToken(alice, 1, 1);
        assertFalse(_config(alice).listed);
    }

    function test_setTokenLimits() public {
        MockERC20 other = new MockERC20();
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        vault.setTokenLimits(address(other), 1, 1);

        vm.expectRevert(PrivateVault.TokenLimitsOutOfRange.selector);
        vault.setTokenLimits(address(token), 0, 2e18);
        vm.expectRevert(PrivateVault.TokenLimitsOutOfRange.selector);
        vault.setTokenLimits(address(token), 3e18, 2e18);

        vm.expectEmit(address(vault));
        emit PrivateVault.TokenLimitsSet(address(token), 1e18, 2e18);
        vault.setTokenLimits(address(token), 1e18, 2e18);
        assertEq(_config(address(token)).largeExitThreshold, 1e18);
        assertEq(_config(address(token)).windowCap, 2e18);
        assertTrue(_config(address(token)).listed, "still listed");
    }

    function test_setTokenFeeRecipient() public {
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        vault.setTokenFeeRecipient(address(0));
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenFeeRecipientSet(alice);
        vault.setTokenFeeRecipient(alice);
        assertEq(vault.tokenFeeRecipient(), alice);
    }

    function test_setTokenEntriesPausedNeedsAListedToken() public {
        address other = address(new MockERC20());
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        vault.setTokenEntriesPaused(other, true);
    }

    /// @notice Listing, limits and the fee recipient are the admin's; a token's entries are the guardian's.
    function test_tokenRolesAreSeparate() public {
        address guardianOnly = makeAddr("guardianOnly");
        address adminOnly = makeAddr("adminOnly");
        vault.grantRole(vault.GUARDIAN_ROLE(), guardianOnly);
        vault.grantRole(vault.DEFAULT_ADMIN_ROLE(), adminOnly);
        vault.renounceRole(vault.GUARDIAN_ROLE(), address(this));
        vault.renounceRole(vault.DEFAULT_ADMIN_ROLE(), address(this));
        bytes32 admin = vault.DEFAULT_ADMIN_ROLE();
        bytes32 guardian = vault.GUARDIAN_ROLE();
        address other = address(new MockERC20());

        vm.startPrank(guardianOnly);
        vm.expectRevert(_denied(guardianOnly, admin));
        vault.listToken(other, 1, 1);
        vm.expectRevert(_denied(guardianOnly, admin));
        vault.setTokenLimits(address(token), type(uint256).max, type(uint256).max);
        vm.expectRevert(_denied(guardianOnly, admin));
        vault.setTokenFeeRecipient(guardianOnly);
        vm.stopPrank();

        vm.prank(adminOnly);
        vm.expectRevert(_denied(adminOnly, guardian));
        vault.setTokenEntriesPaused(address(token), true);

        vm.startPrank(bob);
        vm.expectRevert(_denied(bob, admin));
        vault.listToken(other, 1, 1);
        vm.expectRevert(_denied(bob, guardian));
        vault.setTokenEntriesPaused(address(token), true);
        vm.stopPrank();

        vm.prank(adminOnly);
        vault.listToken(other, 1, 1);
        vm.prank(adminOnly);
        vault.setTokenLimits(other, 2, 2);
        vm.prank(adminOnly);
        vault.setTokenFeeRecipient(adminOnly);
        vm.prank(guardianOnly);
        vault.setTokenEntriesPaused(other, true);
        assertTrue(_config(other).entriesPaused);
    }

    // --------------------------------------------------------------
    // Shield
    // --------------------------------------------------------------

    /// @notice A token shield's ciphertext is exactly NOTE_CIPHERTEXT_LENGTH bytes, as a HYPE shield's.
    function test_aTokenShieldsCiphertextIsTheSdksLength() public {
        token.mint(address(this), 2e18);
        token.approve(address(vault), 2e18);
        uint256[3] memory wrong = [uint256(0), 305, 307];
        for (uint256 w; w < 3; ++w) {
            vm.expectRevert(PrivateVault.BadCiphertextLength.selector);
            vault.shieldToken(address(token), 1e18, 1, new bytes(wrong[w]));
        }
        assertEq(_book(address(token)).backing, T_NOTE);
        vault.shieldToken(address(token), 1e18, 1, new bytes(306));
        assertEq(_book(address(token)).backing, T_NOTE + 1e18);
    }

    /// @notice A token note is H(3, stub, amount, token), inserted beside an empty leaf like a HYPE note.
    function test_shieldTokenAddsANoteAndItsBacking() public {
        uint256 root = vault.root();
        uint256 cm = NoteHash.commitment(77, 5e18, address(token));
        assertTrue(cm != NoteHash.commitment(77, 5e18), "not the HYPE note of the same amount");
        bytes memory ciphertext = abi.encodePacked(hex"beef", new bytes(vault.NOTE_CIPHERTEXT_LENGTH() - 2));
        token.mint(alice, 5e18);
        vm.startPrank(alice);
        token.approve(address(vault), 5e18);
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenBookUpdated(address(token), T_NOTE + 5e18, 0);
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenShielded(alice, address(token), 4, 5e18);
        vm.expectEmit(address(vault));
        emit PrivateVault.NoteAdded(4, cm, ciphertext);
        uint32 index = vault.shieldToken(address(token), 5e18, 77, ciphertext);
        vm.stopPrank();

        assertEq(index, 4, "HYPE note at 0, the first token note at 2");
        assertEq(vault.nextLeafIndex(), 6);
        assertTrue(vault.root() != root);
        assertTrue(vault.isKnownRoot(root));
        assertEq(_book(address(token)).backing, T_NOTE + 5e18);
        assertEq(_book(address(token)).feesAccrued, 0, "no fee on entry");
        assertEq(vault.totalBacking(), FIRST_NOTE, "HYPE untouched");
        _assertTokenAccounting(address(token));
        _assertAccounting();
    }

    /// @notice The root after a token shield is the tree with the note and an empty (0) leaf beside it, as clients
    ///         rebuild it from NoteAdded.
    function test_shieldTokenPairsTheNoteWithAnEmptyLeaf() public {
        PrivateVault fresh = VaultFixture.deploy(address(this), address(entryPoint), collector, THRESHOLD).vault;
        fresh.listToken(address(token), 1, 1);
        token.mint(address(this), 9);
        token.approve(address(fresh), 9);
        fresh.shieldToken(address(token), 9, 77, VaultFixture.noteCiphertext());
        uint256 current = NoteHash.node(NoteHash.commitment(77, 9, address(token)), 0);
        uint256 zero = NoteHash.node(0, 0);
        for (uint256 i = 1; i < fresh.TREE_DEPTH(); ++i) {
            current = NoteHash.node(current, zero);
            zero = NoteHash.node(zero, zero);
        }
        assertEq(fresh.root(), current);
    }

    function test_shieldUnlistedTokenRejected() public {
        MockERC20 other = new MockERC20();
        other.mint(address(this), 1e18);
        other.approve(address(vault), 1e18);
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        vault.shieldToken(address(other), 1e18, 1, VaultFixture.noteCiphertext());
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        vault.shieldToken(address(0), 1e18, 1, VaultFixture.noteCiphertext());
    }

    /// @notice A fee-on-transfer token would back notes with less than they claim: its shield is refused.
    function test_shieldFeeOnTransferTokenRejected() public {
        FeeOnTransferToken fot = new FeeOnTransferToken();
        vault.listToken(address(fot), T_THRESHOLD, T_CAP);
        fot.mint(address(this), 100e18);
        fot.approve(address(vault), 100e18);
        uint32 next = vault.nextLeafIndex();
        vm.expectRevert(PrivateVault.TokenAmountMismatch.selector);
        vault.shieldToken(address(fot), 100e18, 1, VaultFixture.noteCiphertext());
        assertEq(fot.balanceOf(address(vault)), 0);
        assertEq(_book(address(fot)).backing, 0);
        assertEq(vault.nextLeafIndex(), next);
    }

    function test_shieldTokenBounds() public {
        uint256 max = vault.MAX_AMOUNT();
        token.mint(address(this), max);
        token.approve(address(vault), type(uint256).max);
        vm.expectRevert(PrivateVault.ZeroAmount.selector);
        vault.shieldToken(address(token), 0, 1, VaultFixture.noteCiphertext());
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.shieldToken(address(token), max, 1, VaultFixture.noteCiphertext());
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.shieldToken(address(token), 1, FIELD, VaultFixture.noteCiphertext());
        vault.shieldToken(address(token), max - 1, 1, VaultFixture.noteCiphertext());
        assertEq(_book(address(token)).backing, T_NOTE + max - 1);

        // No allowance: the transfer itself fails.
        token.mint(alice, 1);
        vm.prank(alice);
        vm.expectRevert();
        vault.shieldToken(address(token), 1, 1, VaultFixture.noteCiphertext());
        _assertTokenAccounting(address(token));
    }

    /// @notice Each token has its own entries pause, apart from HYPE's; notes already inside still move.
    function test_tokenEntriesPausePerToken() public {
        MockERC20 other = new MockERC20();
        vault.listToken(address(other), T_THRESHOLD, T_CAP);

        vm.expectEmit(address(vault));
        emit PrivateVault.TokenEntriesPaused(address(token), true);
        vault.setTokenEntriesPaused(address(token), true);
        token.mint(address(this), 1e18);
        token.approve(address(vault), 1e18);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        vault.shieldToken(address(token), 1e18, 1, VaultFixture.noteCiphertext());

        _shieldToken(other, 1e18); // another token: open
        _shield(1 ether); // HYPE: open

        vault.transact(_tokenDirect(5, 10e18, bob), ""); // exits still work
        assertEq(token.balanceOf(bob), _netOf(10e18));

        vault.setTokenEntriesPaused(address(token), false);
        vault.shieldToken(address(token), 1e18, 1, VaultFixture.noteCiphertext());

        // The global entries pause closes HYPE and every token at once; reopening it reopens them.
        vault.setEntriesPaused(true);
        token.approve(address(vault), 1e18);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        vault.shieldToken(address(token), 1e18, 1, VaultFixture.noteCiphertext());
        other.approve(address(vault), 1e18);
        vm.expectRevert(PrivateVault.EntriesArePaused.selector);
        vault.shieldToken(address(other), 1e18, 1, VaultFixture.noteCiphertext());
        vault.setEntriesPaused(false);
        _shieldToken(token, 1e18);
        _assertTokenAccounting(address(token));
    }

    // --------------------------------------------------------------
    // Exits
    // --------------------------------------------------------------

    /// @notice The recipient gets the token less 1%, kept in the token for the team; HYPE is not touched.
    function test_tokenExitPaysRecipientAndAccruesTheFeeForTheTeam() public {
        uint256 amount = 50e18;
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenExitCreated(
            5, address(token), bob, _netOf(amount), _feeOf(amount), 0, uint64(block.timestamp)
        );
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenExitPaid(5, address(token), bob, _netOf(amount));
        vm.prank(relayer);
        vault.transact(_tokenDirect(5, amount, bob), "");

        assertEq(token.balanceOf(bob), amount * 99 / 100);
        assertEq(token.balanceOf(relayer), 0);
        PrivateVault.TokenBook memory b = _book(address(token));
        assertEq(b.backing, T_NOTE - amount);
        assertEq(b.pendingExits, 0);
        assertEq(b.feesAccrued, amount / 100);
        assertEq(vault.totalBacking(), FIRST_NOTE);
        assertEq(vault.feesAccrued(), 0, "no HYPE fee on a token exit");
        assertEq(_exit(5).amount, 0);
        _assertTokenAccounting(address(token));
        _assertAccounting();

        vm.expectEmit(address(vault));
        emit PrivateVault.TokenFeesSwept(address(token), team, amount / 100);
        vm.prank(alice); // anyone
        vault.sweepTokenFees(address(token));
        assertEq(token.balanceOf(team), amount / 100);
        assertEq(token.balanceOf(collector), 0);
        assertEq(_book(address(token)).feesAccrued, 0);
        _assertTokenAccounting(address(token));

        vault.sweepTokenFees(address(token)); // nothing left: a no-op
        assertEq(token.balanceOf(team), amount / 100);
    }

    /// @notice As a UserOperation: the gas comes out of the HYPE fee note into the deposit, the token is paid in
    ///         execution.
    function test_tokenExitThroughAUserOpPaysItsGasFromTheFeeNote() public {
        _handle(_op(_tokenAa(address(token), 5, 50e18, GAS_FEE, bob)));
        assertEq(token.balanceOf(bob), _netOf(50e18));
        assertEq(vault.totalBacking(), FIRST_NOTE - GAS_FEE, "the fee note paid the gas");
        assertEq(entryPoint.balanceOf(address(vault)) + beneficiary.balance, GAS_FEE);
        assertEq(vault.feesAccrued(), 0);
        assertEq(vault.pendingExitTotal(), 0);
        assertEq(bob.balance, 0, "no HYPE to the recipient");
        assertEq(_book(address(token)).backing, T_NOTE - 50e18);
        assertEq(vault.nextLeafIndex(), 8, "two pairs");
        _assertTokenAccounting(address(token));
        _assertAccounting();
    }

    /// @notice A private send of a token looks like any private send: nothing leaves but the gas, out of the fee note.
    function test_privateTokenSendPaysOnlyItsGas() public {
        PrivateVault.Transaction memory t = _aaTx(5, 0, GAS_FEE, address(0));
        t.feeAmount = GAS_FEE;
        _handle(_op(t));
        assertTrue(vault.nullifierSpent(7), "the fee note");
        assertEq(vault.totalBacking(), FIRST_NOTE - GAS_FEE);
        assertEq(_book(address(token)).backing, T_NOTE);
        assertEq(vault.feesAccrued(), 0);
        _assertTokenAccounting(address(token));
        _assertAccounting();
    }

    /// @notice A token exit paying out more than the token's threshold waits 24 hours.
    function test_tokenExitAboveTheThresholdIsHeld() public {
        uint256 net = _netOf(150e18);
        assertGt(net, T_THRESHOLD);
        _handle(_op(_tokenAa(address(token), 5, 150e18, GAS_FEE, bob)));
        PrivateVault.Exit memory e = _exit(5);
        assertEq(token.balanceOf(bob), 0);
        assertEq(e.amount, net);
        assertEq(e.asset, address(token));
        assertEq(e.recipient, bob);
        assertEq(e.payableAt, block.timestamp + vault.LARGE_EXIT_DELAY());
        assertEq(_book(address(token)).pendingExits, net);
        assertEq(_book(address(token)).windowOut, 0, "a held exit does not use the window");
        assertEq(vault.pendingExitTotal(), 0, "not HYPE");
        _assertTokenAccounting(address(token));

        vm.warp(e.payableAt - 1);
        vm.expectRevert(PrivateVault.ExitNotDue.selector);
        vault.releaseExit(5);
        vm.warp(e.payableAt);
        vm.expectEmit(address(vault));
        emit PrivateVault.TokenExitPaid(5, address(token), bob, net);
        vault.releaseExit(5);
        assertEq(token.balanceOf(bob), net);
        assertEq(_book(address(token)).pendingExits, 0);
        _assertTokenAccounting(address(token));
        _assertAccounting();
    }

    /// @notice Exits paid at once are capped per 24-hour window: the one that would go above the cap waits, a smaller
    ///         one that fits is paid, and a new window starts 24 hours after the first.
    function test_windowCapHoldsThenResets() public {
        vm.warp(1_800_000_000);
        uint256 start = block.timestamp;
        // Three exits of 99 net each: 297 of the 300 cap.
        for (uint256 i; i < 3; ++i) {
            vault.transact(_tokenDirect(5 + 4 * i, 100e18, bob), "");
        }
        assertEq(token.balanceOf(bob), 3 * _netOf(100e18));
        assertEq(_book(address(token)).windowOut, 3 * _netOf(100e18));
        assertEq(_book(address(token)).windowStart, start);

        // 9.9 more would make 306.9: held.
        vm.warp(start + 1 hours);
        vault.transact(_tokenDirect(41, 10e18, alice), "");
        assertEq(token.balanceOf(alice), 0, "held by the window cap");
        assertEq(_exit(41).payableAt, block.timestamp + vault.LARGE_EXIT_DELAY());

        // 2.97 fits: paid.
        vault.transact(_tokenDirect(45, 3e18, alice), "");
        assertEq(token.balanceOf(alice), _netOf(3e18));
        assertEq(_book(address(token)).windowOut, 3 * _netOf(100e18) + _netOf(3e18));

        // Still the same window one second before its end.
        vm.warp(start + vault.TOKEN_WINDOW() - 1);
        vault.transact(_tokenDirect(49, 10e18, alice), "");
        assertGt(_exit(49).payableAt, block.timestamp, "held");

        // A new window: paid at once, the window restarts from this exit.
        vm.warp(start + vault.TOKEN_WINDOW());
        uint256 before = token.balanceOf(bob);
        vault.transact(_tokenDirect(53, 100e18, bob), "");
        assertEq(token.balanceOf(bob) - before, _netOf(100e18));
        assertEq(_book(address(token)).windowStart, block.timestamp);
        assertEq(_book(address(token)).windowOut, _netOf(100e18));

        // The held one is released after its own delay.
        vm.warp(start + 1 hours + vault.LARGE_EXIT_DELAY());
        vault.releaseExit(41);
        assertEq(token.balanceOf(alice), _netOf(3e18) + _netOf(10e18));
        _assertTokenAccounting(address(token));
    }

    /// @notice An exit larger than the cap alone is held even under a higher threshold.
    /// @notice With the window cap equal to the threshold, the first exit under it is paid and the next one that would
    ///         go past the cap waits, although it is under the threshold on its own.
    function test_capEqualToThresholdHoldsTheSecondExit() public {
        vault.setTokenLimits(address(token), 50e18, 50e18);
        vault.transact(_tokenDirect(5, 40e18, bob), "");
        assertEq(token.balanceOf(bob), _netOf(40e18));
        vault.transact(_tokenDirect(9, 40e18, bob), "");
        assertEq(token.balanceOf(bob), _netOf(40e18), "second exit held by the cap");
        assertEq(_book(address(token)).windowOut, _netOf(40e18));
        _assertTokenAccounting(address(token));
    }

    /// @notice The guardian stops a held token exit; it is not paid until resumed.
    function test_guardianStopsAndResumesATokenExit() public {
        vault.transact(_tokenDirect(5, 150e18, bob), "");
        uint256 net = _exit(5).amount;
        vault.stopExit(5);
        vm.warp(block.timestamp + vault.STOP_LIMIT() - 1);
        vm.expectRevert(PrivateVault.ExitIsStopped.selector);
        vault.releaseExit(5);
        assertEq(_book(address(token)).pendingExits, net, "still reserved");
        _assertTokenAccounting(address(token));

        vault.resumeExit(5);
        vault.releaseExit(5);
        assertEq(token.balanceOf(bob), net);
        _assertTokenAccounting(address(token));
    }

    /// @notice A token exit stopped between validation and execution is not paid by the execution step.
    function test_tokenExitStoppedBeforeExecutionIsNotPaid() public {
        PackedUserOperation memory op = _op(_tokenAa(address(token), 5, 10e18, GAS_FEE, bob));
        vm.prank(address(entryPoint));
        assertEq(vault.validateUserOp(op, bytes32(0), 0), 0);
        vault.stopExit(5);
        vm.prank(address(entryPoint));
        vault.execute4337(5);
        assertEq(token.balanceOf(bob), 0);
        assertEq(_exit(5).amount, _netOf(10e18));
    }

    /// @notice A token that refuses the payout (an issuer's blocklist) does not make the execution step revert: the
    ///         exit stays for `releaseExit`, and the operation's spend and gas stand.
    function test_revertingTokenTransferKeepsTheExit() public {
        BlocklistToken bl = new BlocklistToken();
        vault.listToken(address(bl), T_THRESHOLD, T_CAP);
        bl.mint(address(this), 100e18);
        bl.approve(address(vault), 100e18);
        vault.shieldToken(address(bl), 100e18, 1, VaultFixture.noteCiphertext());
        bl.setBlocked(address(vault), true);

        vm.recordLogs();
        _handle(_op(_tokenAa(address(bl), 5, 10e18, GAS_FEE, bob)));
        assertTrue(_opSucceeded(), "the execution step did not revert");
        assertTrue(vault.nullifierSpent(5));
        PrivateVault.Exit memory e = _exit(5);
        assertEq(e.amount, _netOf(10e18));
        assertEq(e.asset, address(bl));
        assertEq(_book(address(bl)).pendingExits, _netOf(10e18));
        assertEq(vault.totalBacking(), FIRST_NOTE - GAS_FEE);
        _assertTokenAccounting(address(bl));
        _assertAccounting();

        vm.expectRevert(abi.encodeWithSelector(BlocklistToken.Blocked.selector, address(vault)));
        vault.releaseExit(5);

        // HYPE and other tokens are not affected.
        vault.transact(_tokenDirect(9, 10e18, bob), "");
        assertEq(token.balanceOf(bob), _netOf(10e18));
        _handle(_op(_aaTx(13, 1 ether, GAS_FEE, alice)));
        assertEq(alice.balance, _net(1 ether, GAS_FEE));

        bl.setBlocked(address(vault), false);
        vault.releaseExit(5);
        assertEq(bl.balanceOf(bob), _netOf(10e18));
        assertEq(_book(address(bl)).pendingExits, 0);
        _assertTokenAccounting(address(bl));
    }

    /// @notice The same with a token that returns false instead of reverting.
    function test_falseReturningTokenKeepsTheExit() public {
        FalseReturningToken fr = new FalseReturningToken();
        vault.listToken(address(fr), T_THRESHOLD, T_CAP);
        fr.mint(address(this), 100e18);
        fr.approve(address(vault), 100e18);
        vault.shieldToken(address(fr), 100e18, 1, VaultFixture.noteCiphertext());
        fr.setFailing(true);

        vm.recordLogs();
        _handle(_op(_tokenAa(address(fr), 5, 10e18, GAS_FEE, bob)));
        assertTrue(_opSucceeded());
        assertEq(_exit(5).amount, _netOf(10e18));
        vm.expectRevert(abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, address(fr)));
        vault.releaseExit(5);

        fr.setFailing(false);
        vault.releaseExit(5);
        assertEq(fr.balanceOf(bob), _netOf(10e18));
        _assertTokenAccounting(address(fr));
    }

    /// @notice A direct token exit the token refuses reverts as a whole: nothing is spent, the notes stay usable.
    function test_directTokenExitTheTokenRefusesReverts() public {
        BlocklistToken bl = new BlocklistToken();
        vault.listToken(address(bl), T_THRESHOLD, T_CAP);
        bl.mint(address(this), 100e18);
        bl.approve(address(vault), 100e18);
        vault.shieldToken(address(bl), 100e18, 1, VaultFixture.noteCiphertext());
        bl.setBlocked(bob, true);
        PrivateVault.Transaction memory t = VaultFixture.tokenTx(vault, 5, address(bl), 10e18, 0, bob, address(0), "");
        vm.expectRevert(abi.encodeWithSelector(BlocklistToken.Blocked.selector, bob));
        vault.transact(t, "");
        assertFalse(vault.nullifierSpent(5));
        assertEq(_book(address(bl)).backing, 100e18);
    }

    // --------------------------------------------------------------
    // What leaves
    // --------------------------------------------------------------

    /// @notice A token exit pays its gas, and only its gas, out of the fee note: an extra HYPE exit beside it is
    ///         refused, as is a fee note paying less than the gas.
    function test_tokenExitWithAnExtraHypeExitRejected() public {
        PrivateVault.Transaction memory t = _tokenAa(address(token), 5, 10e18, GAS_FEE, bob);
        t.feeAmount = GAS_FEE + 1 ether;
        _expectValidationRevert(PrivateVault.FeeAmountNotGasFee.selector);
        _handle(_op(t));

        t.feeAmount = GAS_FEE - 1;
        _expectValidationRevert(PrivateVault.FeeAmountNotGasFee.selector);
        _handle(_op(t));

        PrivateVault.Transaction memory d = _tokenDirect(5, 10e18, bob);
        d.feeAmount = 1 ether;
        vm.expectRevert(PrivateVault.FeeAmountNotGasFee.selector);
        vault.transact(d, "");
        assertFalse(vault.nullifierSpent(5));
        assertEq(bob.balance, 0);
    }

    /// @notice On the HYPE side, the gas fee comes out of what leaves: never more than it.
    function test_gasFeeAboveTheHypeLeavingRejected() public {
        PrivateVault.Transaction memory t = _aaTx(5, 0, GAS_FEE, address(0));
        t.feeAmount = GAS_FEE - 1;
        PackedUserOperation memory op = _op(t);
        op.gasFees = bytes32(0);
        vm.prank(address(entryPoint));
        vm.expectRevert(PrivateVault.FeeExceedsExit.selector);
        vault.validateUserOp(op, bytes32(0), 0);
    }

    function test_tokenExitRules() public {
        PrivateVault.Transaction memory t = _tokenDirect(5, 0, bob);
        vm.expectRevert(PrivateVault.ZeroAmount.selector);
        vault.transact(t, "");

        t = _tokenDirect(5, 1e18, bob);
        t.exitAsset = address(new MockERC20());
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        vault.transact(t, "");

        t = _tokenDirect(5, 1e18, address(0));
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        vault.transact(t, "");

        // A sound circuit never lets a token exit exceed that token's notes; even so the vault cannot pay it.
        t = _tokenDirect(5, T_NOTE + 1, bob);
        vm.expectRevert();
        vault.transact(t, "");
        // HYPE notes do not back a token exit, nor token notes a HYPE one.
        vault.transact(_tokenDirect(5, T_NOTE, bob), "");
        t = _tokenDirect(9, 1, bob);
        vm.expectRevert();
        vault.transact(t, "");
        t = _directTx(13, FIRST_NOTE + 1, 0, bob);
        vm.expectRevert();
        vault.transact(t, "");
        _assertTokenAccounting(address(token));
        _assertAccounting();
    }

    function testFuzz_amountsFromTwoTo120Rejected(uint256 amount, bool asFee) public {
        amount = bound(amount, vault.MAX_AMOUNT(), type(uint256).max);
        PrivateVault.Transaction memory t = _tokenDirect(5, 1e18, bob);
        if (asFee) t.feeAmount = amount;
        else t.exitAmount = amount;
        vm.expectRevert(PrivateVault.AmountTooLarge.selector);
        vault.transact(t, "");
    }

    /// @notice The guardian's pause stops token spends and payouts too; shields and fee sweeps go on.
    function test_pauseStopsTokenSpendsAndPayouts() public {
        vault.transact(_tokenDirect(5, 150e18, bob), ""); // held
        vault.pause();
        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.releaseExit(5);
        PrivateVault.Transaction memory t = _tokenDirect(9, 1e18, bob);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        vault.transact(t, "");

        _shieldToken(token, 1e18);
        vault.sweepTokenFees(address(token));
        assertEq(token.balanceOf(team), _feeOf(150e18));

        vault.unpause();
        vault.releaseExit(5);
        assertEq(token.balanceOf(bob), _netOf(150e18));
        _assertTokenAccounting(address(token));
    }

    /// @notice Until the admin names a token fee recipient, token fees accrue and cannot be swept.
    function test_sweepTokenFeesNeedsARecipient() public {
        PrivateVault fresh = VaultFixture.deploy(address(this), address(entryPoint), collector, THRESHOLD).vault;
        fresh.listToken(address(token), T_THRESHOLD, T_CAP);
        token.mint(address(this), 10e18);
        token.approve(address(fresh), 10e18);
        fresh.shieldToken(address(token), 10e18, 1, VaultFixture.noteCiphertext());
        fresh.transact(VaultFixture.tokenTx(fresh, 5, address(token), 10e18, 0, bob, address(0), ""), "");
        vm.expectRevert(PrivateVault.ZeroAddress.selector);
        fresh.sweepTokenFees(address(token));
        fresh.setTokenFeeRecipient(team);
        fresh.sweepTokenFees(address(token));
        assertEq(token.balanceOf(team), _feeOf(10e18));
    }

    /// @dev Any token exit: the recipient gets the net (at once, or after the hold by the threshold or the window),
    ///      the team the fee; the token's notes lose exactly the exit, and the vault holds exactly its buckets.
    function testFuzz_tokenExitMath(uint256 amount, uint256 threshold, uint256 cap) public {
        amount = bound(amount, 1, T_NOTE);
        threshold = bound(threshold, 1, 2 * T_NOTE);
        cap = bound(cap, threshold, 4 * T_NOTE);
        vault.setTokenLimits(address(token), threshold, cap);
        (uint256 fee, uint256 net) = vault.exitFeeOf(amount);
        bool held = net > threshold || net > cap;

        vault.transact(_tokenDirect(5, amount, bob), "");
        assertEq(token.balanceOf(bob), held ? 0 : net);
        PrivateVault.TokenBook memory b = _book(address(token));
        assertEq(b.backing, T_NOTE - amount);
        assertEq(b.pendingExits, held ? net : 0);
        assertEq(b.feesAccrued, fee);
        assertEq(b.windowOut, held ? 0 : net);
        _assertTokenAccounting(address(token));
        if (held) {
            vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
            vault.releaseExit(5);
            assertEq(token.balanceOf(bob), net);
            _assertTokenAccounting(address(token));
        }
    }
}
