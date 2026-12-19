// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {IEntryPoint, PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";
import {ForkDeployment} from "./utils/ForkDeployment.sol";

/// @notice The bridge against a deployment made fresh on a fork of BNB Chain and Relay's real depository: a vault exit
///         of BNB (through the EntryPoint, as the app sends it) pays an Out box, which then makes a recorded Relay
///         quote's call into Relay's depository, with the amount as its value; an Out box past its deadline, BNB
///         reaching it after its refund, one funded by an exit the vault held 24 hours, and In boxes of BNB and of
///         STEALTH all become notes in the vault. A token the vault does not list (USDT) landing on an In box goes to
///         the box's owner.
/// @dev The deployment is ForkDeployment's, with a verifier that accepts every proof and a real Flap launch standing in
///      for STEALTH. The quote is test/fixtures/perps/relay-quotes.json, recorded by script/perps-relay-fixture.sh: its
///      call does not depend on the block, so the fork runs at the latest block (BSC_RPC's default node keeps no
///      archive), or at FORK_BLOCK if set. BSC_RPC selects the node; SKIP_FORK=true skips the suite.
contract PerpsBridgeForkTest is Test {
    /// @dev Holds every role on the deployment, and the bridge's three roles.
    address immutable ADMIN = makeAddr("admin");
    address constant ENTRY_POINT = ForkDeployment.ENTRY_POINT;
    address constant RELAY_DEPOSITORY = 0x4cD00E387622C35bDDB9b4c962C136462338BC31;
    /// @dev The depository's `depositNative(address,bytes32)`, the one call a native route makes.
    bytes4 constant DEPOSIT_NATIVE = 0x49290c1c;
    /// @dev A BEP-20 the vault does not list.
    address constant USDT = 0x55d398326f99059fF775485246999027B3197955;

    /// @dev Gas fields of a real operation at BNB Chain's usual 0.05 gwei.
    uint128 constant VERIFICATION_GAS = 7_000_000;
    uint128 constant CALL_GAS = 2_500_000;
    uint256 constant PRE_VERIFICATION_GAS = 300_000;
    uint128 constant GAS_PRICE = 0.05 gwei;
    uint256 constant GAS_FEE = 0.002 ether;
    uint256 constant STUB = 0xabc;
    uint256 constant FEE = 0.0002 ether;

    struct Quote {
        address to;
        uint256 value;
        bytes data;
    }

    PrivateVault vault;
    address stealth;
    PerpsBridge bridge;
    Quote quote;
    uint256 amount;
    address keeper = makeAddr("keeper");
    address perps = makeAddr("perps");
    bytes ciphertext;
    bool skipped;
    uint256 nextNullifier = uint256(keccak256("perps fork nullifier")) % (1 << 200);

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        string memory fixture = vm.readFile("test/fixtures/perps/relay-quotes.json");
        string memory rpc = vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com"));
        uint256 forkBlock = vm.envOr("FORK_BLOCK", uint256(0));
        if (forkBlock == 0) vm.createSelectFork(rpc);
        else vm.createSelectFork(rpc, forkBlock);
        quote = Quote(
            vm.parseJsonAddress(fixture, ".native.to"),
            vm.parseUint(vm.parseJsonString(fixture, ".native.value")),
            vm.parseJsonBytes(fixture, ".native.data")
        );
        amount = vm.parseUint(vm.parseJsonString(fixture, ".native.amount"));

        // The deployment, with a verifier that accepts every proof and the stand-in for STEALTH listed.
        ForkDeployment.Stealth memory s = ForkDeployment.deploy(ADMIN);
        vault = s.vault;
        stealth = s.token;

        // The bridge as DeployPerps makes it.
        address[] memory targets = new address[](1);
        targets[0] = RELAY_DEPOSITORY;
        bytes memory init = abi.encodeCall(PerpsBridge.initialize, (ADMIN, ADMIN, ADMIN, targets));
        bridge = PerpsBridge(
            payable(address(new ERC1967Proxy(address(new PerpsBridge(IPerpsVault(address(vault)))), init)))
        );

        // Notes to exit from.
        vm.deal(address(this), 1_000 ether);
        vault.shield{value: 500 ether}(1, VaultFixture.noteCiphertext());

        ciphertext = new bytes(306);
        for (uint256 k; k < ciphertext.length; ++k) {
            ciphertext[k] = bytes1(uint8(k));
        }
    }

    // --------------------------------------------------------------
    // Helpers
    // --------------------------------------------------------------

    function _out(uint256 amount_, uint256 fee) internal view returns (PerpsBridge.Out memory) {
        return PerpsBridge.Out({
            asset: address(0),
            amount: amount_,
            fee: fee,
            target: quote.to,
            callHash: keccak256(quote.data),
            deadline: uint64(block.timestamp + 20 minutes),
            refundStub: STUB,
            refundCiphertextHash: keccak256(ciphertext),
            ownerHash: keccak256(abi.encode(perps, keccak256("perps owner salt")))
        });
    }

    function _in(address asset, uint256 minAmount, uint256 fee) internal view returns (PerpsBridge.In memory) {
        return PerpsBridge.In({
            asset: asset,
            minAmount: minAmount,
            fee: fee,
            deadline: uint64(block.timestamp + 2 hours),
            stub: STUB,
            ciphertextHash: keccak256(ciphertext),
            ownerHash: keccak256(abi.encode(perps, keccak256("perps owner salt")))
        });
    }

    function _nullifier() internal returns (uint256 nf) {
        nf = nextNullifier;
        nextNullifier += 3;
    }

    function _grossFor(uint256 net) internal view returns (uint256 gross) {
        gross = net * 10_000 / 9_900;
        while (true) {
            (, uint256 n) = vault.exitFeeOf(gross);
            if (n >= net) return gross;
            ++gross;
        }
    }

    /// @dev A BNB exit paying at least `net` to `to`, as the app sends it: a UserOperation through the real EntryPoint,
    ///      its gas paid out of the exit, the rest paid in execution. Returns what the exit pays.
    function _exitNative4337(address to, uint256 net) internal returns (uint256 paid) {
        uint256 gross = _grossFor(net) + GAS_FEE;
        PrivateVault.Transaction memory t =
            VaultFixture.exitTx(vault, _nullifier(), gross, GAS_FEE, to, address(vault), abi.encode(uint256(CALL_GAS)));
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = VaultFixture.userOp(vault, t, VERIFICATION_GAS, CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
        address bundler = makeAddr("bundler");
        vm.prank(bundler, bundler);
        IEntryPoint(ENTRY_POINT).handleOps(ops, payable(bundler));
        (, paid) = vault.exitFeeOf(gross - GAS_FEE);
    }

    function _exitNative(address to, uint256 gross) internal returns (uint256 id, uint256 net) {
        id = _nullifier();
        vault.transact(VaultFixture.exitTx(vault, id, gross, 0, to, address(0), ""), "");
        (, net) = vault.exitFeeOf(gross);
    }

    /// @dev The vault's note in the recorded logs: shielded by the bridge, `amount_` of `asset` for STUB, with the
    ///      box's ciphertext.
    function _assertNote(Vm.Log[] memory logs, address asset, uint256 amount_) internal view {
        bytes32 shielded = asset == address(0)
            ? keccak256("Shielded(address,uint256,uint256)")
            : keccak256("TokenShielded(address,address,uint256,uint256)");
        bool seen;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter != address(vault)) continue;
            if (logs[k].topics[0] == shielded) {
                assertEq(address(uint160(uint256(logs[k].topics[1]))), address(bridge), "shielded by the bridge");
                assertEq(abi.decode(logs[k].data, (uint256)), amount_, "shielded amount");
                seen = true;
            } else if (seen && logs[k].topics[0] == keccak256("NoteAdded(uint256,uint256,bytes)")) {
                (uint256 cm, bytes memory c) = abi.decode(logs[k].data, (uint256, bytes));
                assertEq(cm, NoteHash.commitment(STUB, amount_, asset), "the note's commitment");
                assertEq(c, ciphertext);
                return;
            }
        }
        revert("no note from the vault");
    }

    function _assertBridgeEmpty() internal view {
        assertEq(address(bridge).balance, 0, "bridge BNB");
        assertEq(IERC20(stealth).balanceOf(address(bridge)), 0, "bridge STEALTH");
        assertEq(IERC20(stealth).allowance(address(bridge), address(vault)), 0, "allowance to the vault");
    }

    // --------------------------------------------------------------
    // Tests
    // --------------------------------------------------------------

    /// @notice The recorded quote is one native deposit into the bridge's one target, with the amount as its value.
    function test_theQuoteCallsTheDepository() public {
        vm.skip(skipped);
        assertEq(quote.to, RELAY_DEPOSITORY);
        assertEq(quote.value, amount);
        assertEq(bytes4(quote.data), DEPOSIT_NATIVE);
        assertGt(RELAY_DEPOSITORY.code.length, 0);
    }

    /// @notice The app's UserOperation exits BNB to the box, paid in execution; the keeper's send makes the quote's
    ///         call into Relay's depository with exactly the amount as its value.
    function test_nativeFunding_throughTheEntryPoint_intoRelaysDepository() public {
        vm.skip(skipped);
        PerpsBridge.Out memory o = _out(amount, FEE);
        address box = bridge.outAddress(o);
        uint256 net = _exitNative4337(box, o.amount + o.fee);
        assertEq(box.balance, net, "the exit paid the box in execution");
        uint256 before = RELAY_DEPOSITORY.balance;

        vm.recordLogs();
        vm.prank(keeper);
        uint256 gasBefore = gasleft();
        assertEq(bridge.send(o, quote.data, ciphertext), amount);
        emit log_named_uint("send(BNB) gas", gasBefore - gasleft());
        assertEq(RELAY_DEPOSITORY.balance, before + amount);
        assertEq(keeper.balance, o.fee);
        uint256 back = net - o.fee - amount;
        if (back != 0) _assertNote(vm.getRecordedLogs(), address(0), back);
        assertEq(box.balance, 0);
        _assertBridgeEmpty();
    }

    /// @notice A box past its deadline, never sent, becomes a note in the vault; so does BNB reaching it after its
    ///         refund.
    function test_expiredAndLateFunds_becomeNotes() public {
        vm.skip(skipped);
        PerpsBridge.Out memory o = _out(amount, FEE);
        address box = bridge.outAddress(o);
        (, uint256 net) = _exitNative(box, _grossFor(o.amount + o.fee));
        vm.warp(o.deadline + 1);

        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), net - o.fee);
        _assertNote(vm.getRecordedLogs(), address(0), net - o.fee);
        assertEq(keeper.balance, o.fee);

        (, uint256 late) = _exitNative(box, 0.5 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.shieldOut(o, address(0), ciphertext), late);
        _assertNote(vm.getRecordedLogs(), address(0), late);
        assertEq(keeper.balance, o.fee, "no fee for a late note");
        _assertBridgeEmpty();
    }

    /// @notice A funding above the vault's BNB threshold (140) is held 24 hours, past the box's deadline: the send
    ///         cannot happen, and the box refunds in full once the exit is released, within the grace.
    function test_aHeldNativeFunding_refundsWhenReleased() public {
        vm.skip(skipped);
        PerpsBridge.Out memory o = _out(vault.largeExitThreshold() + 10 ether, FEE);
        address box = bridge.outAddress(o);
        (uint256 id, uint256 net) = _exitNative(box, _grossFor(o.amount + o.fee));
        assertEq(box.balance, 0, "held");
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotEnough.selector, 0, o.amount + o.fee));
        bridge.send(o, quote.data, ciphertext);

        vm.warp(block.timestamp + vault.LARGE_EXIT_DELAY());
        vault.releaseExit(id);
        assertEq(box.balance, net);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), net - o.fee);
        _assertNote(vm.getRecordedLogs(), address(0), net - o.fee);
    }

    /// @notice What Relay delivers to an In box becomes one note in the vault, in BNB or in STEALTH; a token the vault
    ///         does not list, landing on an In box, cannot become a note and goes to the box's owner.
    function test_inBoxes_completeIntoNotes() public {
        vm.skip(skipped);
        PerpsBridge.In memory i = _in(address(0), 0.05 ether, FEE);
        address box = bridge.inAddress(i);
        (bool ok,) = box.call{value: 0.06 ether}("");
        assertTrue(ok);
        vm.recordLogs();
        vm.prank(keeper);
        uint256 gasBefore = gasleft();
        assertEq(bridge.complete(i, ciphertext), 0.06 ether - FEE);
        emit log_named_uint("complete(BNB) gas", gasBefore - gasleft());
        _assertNote(vm.getRecordedLogs(), address(0), 0.06 ether - FEE);
        assertEq(keeper.balance, FEE);

        PerpsBridge.In memory t = _in(stealth, 1_000 ether, 10 ether);
        address tokenBox = bridge.inAddress(t);
        deal(stealth, tokenBox, 1_500 ether);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(t, ciphertext), 1_490 ether);
        _assertNote(vm.getRecordedLogs(), stealth, 1_490 ether);
        assertEq(IERC20(stealth).balanceOf(keeper), 10 ether);

        deal(USDT, box, 3 ether);
        vm.expectRevert(PrivateVault.TokenNotListed.selector);
        bridge.shieldIn(i, USDT, ciphertext);
        vm.prank(keeper);
        assertEq(bridge.sweepIn(i, USDT, perps, keccak256("perps owner salt")), 3 ether);
        assertEq(IERC20(USDT).balanceOf(perps), 3 ether);
        _assertBridgeEmpty();
    }
}
