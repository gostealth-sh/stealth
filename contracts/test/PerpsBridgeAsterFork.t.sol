// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {NoteHash} from "../src/libraries/NoteHash.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

/// @notice The bridge as DeployPerpsAster makes it, against stealth's vault as deployed on BNB Chain and Aster's perps
///         vault (docs/bnb/aster-perps.md, plan 7.1), on a fork pinned at block 139,950,848:
///         - a vault exit of BNB pays an Out box, whose `send` makes the one call it committed to, Aster's
///           `depositFor(NATIVE, perps, amount, 1)` with the amount as its value: Aster's `Deposit` names the perps
///           address and the amount, the bridge keeps nothing, the caller gets the fee and the rest becomes the box's
///           note;
///         - any other calldata is refused (`WrongCall`), and a committed call Aster refuses (a wrong amount, BNB
///           removed by Aster's admin Safe, a reverting vault) leaves the box to its refund, the whole of it a note;
///         - In boxes complete BNB and, once the vault lists USDT as ListUSDT does, USDT into notes.
/// @dev The vault is the one on chain, with its verifier mocked to accept every proof, so that a test can exit from
///      it: nothing else of the vault is changed. BSC_RPC must be an archive node; SKIP_FORK=true skips the suite.
contract PerpsBridgeAsterForkTest is Test {
    uint256 constant FORK_BLOCK = 139_950_848;
    PrivateVault constant VAULT = PrivateVault(payable(0x8cE50B204Dac14D08E5177681d83a2a40e00483C));
    /// @dev Holds every role on stealth's vault, and the bridge's three roles (DeployPerpsAster).
    address constant DEPLOYER = 0x00953907099f7e7F26418265A2b28C40381F06E6;
    address constant ASTER_VAULT = 0x128463A60784c4D3f46c23Af3f65Ed859Ba87974;
    address constant ASTER_NATIVE = 0xfdAE1bA7C826aBDc4c99903c8056f82a1A04a615;
    /// @dev Holds Aster's ADMIN_ROLE, which may `removeToken` (X2, X5), read on chain.
    address constant ASTER_SAFE = 0xa8c0C6Ee62F5AD95730fe23cCF37d1c1FFAA1c3f;
    address constant USDT = 0x55d398326f99059fF775485246999027B3197955;
    /// @dev ListUSDT's limits.
    uint256 constant USDT_THRESHOLD = 62_000 ether;
    uint256 constant USDT_WINDOW_CAP = 310_000 ether;
    uint256 constant USDT_MIN_SHIELD = 0.66 ether;

    bytes32 constant DEPOSIT = keccak256("Deposit(address,address,bool,uint256,uint256)");
    uint256 constant STUB = 0xabc;
    uint256 constant AMOUNT = 0.05 ether;
    uint256 constant FEE = 0.0002 ether;

    PerpsBridge bridge;
    address keeper = makeAddr("keeper");
    address perps = makeAddr("perps");
    bytes32 ownerSalt = keccak256("perps owner salt");
    bytes ciphertext;
    bool skipped;
    uint256 nextNullifier = uint256(keccak256("aster fork nullifier")) % (1 << 200);

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")), FORK_BLOCK);
        assertTrue(VAULT.hasRole(VAULT.DEFAULT_ADMIN_ROLE(), DEPLOYER));

        address[] memory targets = new address[](1);
        targets[0] = ASTER_VAULT;
        bytes memory init = abi.encodeCall(PerpsBridge.initialize, (DEPLOYER, DEPLOYER, DEPLOYER, targets));
        vm.startPrank(DEPLOYER);
        bridge = PerpsBridge(
            payable(address(new ERC1967Proxy(address(new PerpsBridge(IPerpsVault(address(VAULT)))), init)))
        );
        vm.stopPrank();

        // Exits need a proof: the vault's verifier accepts any here. Notes to exit from.
        vm.mockCall(address(VAULT.verifier()), abi.encodeWithSelector(IVerifier.verify.selector), abi.encode(true));
        vm.deal(address(this), 100 ether);
        VAULT.shield{value: 20 ether}(1, VaultFixture.noteCiphertext());

        ciphertext = new bytes(306);
        for (uint256 k; k < ciphertext.length; ++k) {
            ciphertext[k] = bytes1(uint8(k));
        }
    }

    // --------------------------------------------------------------
    // Helpers
    // --------------------------------------------------------------

    function _depositCall(address forAddress, uint256 amount, uint256 broker) internal pure returns (bytes memory) {
        return abi.encodeWithSignature(
            "depositFor(address,address,uint256,uint256)", ASTER_NATIVE, forAddress, amount, broker
        );
    }

    function _out(bytes memory call) internal view returns (PerpsBridge.Out memory) {
        return PerpsBridge.Out({
            asset: address(0),
            amount: AMOUNT,
            fee: FEE,
            target: ASTER_VAULT,
            callHash: keccak256(call),
            deadline: uint64(block.timestamp + 20 minutes),
            refundStub: STUB,
            refundCiphertextHash: keccak256(ciphertext),
            ownerHash: bridge.ownerHashOf(perps, ownerSalt)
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
            ownerHash: bridge.ownerHashOf(perps, ownerSalt)
        });
    }

    function _grossFor(uint256 net) internal view returns (uint256 gross) {
        gross = net * 10_000 / 9_900;
        while (true) {
            (, uint256 n) = VAULT.exitFeeOf(gross);
            if (n >= net) return gross;
            ++gross;
        }
    }

    /// @dev A BNB exit from the vault paying at least `net` to `to`, at once; returns what it paid.
    function _exitNative(address to, uint256 net) internal returns (uint256 paid) {
        uint256 gross = _grossFor(net);
        uint256 nf = nextNullifier;
        nextNullifier += 3;
        VAULT.transact(VaultFixture.exitTx(VAULT, nf, gross, 0, to, address(0), ""), "");
        (, paid) = VAULT.exitFeeOf(gross);
        assertEq(to.balance, paid, "the exit paid the box at once");
    }

    /// @dev The vault's note in the recorded logs: shielded by the bridge, `amount` of `asset` for STUB, with the
    ///      box's ciphertext.
    function _assertNote(Vm.Log[] memory logs, address asset, uint256 amount) internal view {
        bytes32 shielded = asset == address(0)
            ? keccak256("Shielded(address,uint256,uint256)")
            : keccak256("TokenShielded(address,address,uint256,uint256)");
        bool seen;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter != address(VAULT)) continue;
            if (logs[k].topics[0] == shielded) {
                assertEq(address(uint160(uint256(logs[k].topics[1]))), address(bridge), "shielded by the bridge");
                assertEq(abi.decode(logs[k].data, (uint256)), amount, "shielded amount");
                seen = true;
            } else if (seen && logs[k].topics[0] == keccak256("NoteAdded(uint256,uint256,bytes)")) {
                (uint256 cm, bytes memory c) = abi.decode(logs[k].data, (uint256, bytes));
                assertEq(cm, NoteHash.commitment(STUB, amount, asset), "the note's commitment");
                assertEq(c, ciphertext);
                return;
            }
        }
        revert("no note from the vault");
    }

    /// @dev Aster's one `Deposit` in the logs: for `account`, native BNB, `amount`, broker 1.
    function _assertDeposit(Vm.Log[] memory logs, address account, uint256 amount) internal pure {
        uint256 seen;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter != ASTER_VAULT || logs[k].topics[0] != DEPOSIT) continue;
            ++seen;
            assertEq(address(uint160(uint256(logs[k].topics[1]))), account, "Deposit's account");
            assertEq(address(uint160(uint256(logs[k].topics[2]))), ASTER_NATIVE, "Deposit's currency");
            (bool isNative, uint256 amount_, uint256 broker) = abi.decode(logs[k].data, (bool, uint256, uint256));
            assertTrue(isNative, "Deposit isNative");
            assertEq(amount_, amount, "Deposit's amount");
            assertEq(broker, 1, "Deposit's broker");
        }
        assertEq(seen, 1, "one Deposit");
    }

    function _assertBridgeEmpty() internal view {
        assertEq(address(bridge).balance, 0, "bridge BNB");
        assertEq(IERC20(USDT).balanceOf(address(bridge)), 0, "bridge USDT");
        assertEq(IERC20(USDT).allowance(address(bridge), address(VAULT)), 0, "allowance to the vault");
    }

    /// @dev USDT listed as ListUSDT lists it.
    function _listUsdt() internal {
        vm.startPrank(DEPLOYER);
        VAULT.listToken(USDT, USDT_THRESHOLD, USDT_WINDOW_CAP);
        VAULT.setTokenMinShield(USDT, USDT_MIN_SHIELD);
        vm.stopPrank();
    }

    // --------------------------------------------------------------
    // Out: funding the perps account on Aster
    // --------------------------------------------------------------

    /// @notice A vault exit pays the box; the keeper's `send` deposits exactly the amount on Aster for the perps
    ///         address. The bridge keeps nothing, the keeper gets the fee, and what the exit paid above amount and fee
    ///         becomes the box's note.
    function test_send_depositsForThePerpsAddressOnAster() public {
        vm.skip(skipped);
        bytes memory call = _depositCall(perps, AMOUNT, 1);
        PerpsBridge.Out memory o = _out(call);
        address box = bridge.outAddress(o);
        uint256 rest = 0.01 ether;
        uint256 paid = _exitNative(box, AMOUNT + FEE + rest);
        uint256 asterBefore = ASTER_VAULT.balance;

        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.send(o, call, ciphertext), AMOUNT);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertDeposit(logs, perps, AMOUNT);
        _assertNote(logs, address(0), paid - FEE - AMOUNT);
        assertGe(paid - FEE - AMOUNT, rest);
        assertEq(ASTER_VAULT.balance, asterBefore + AMOUNT, "Aster took the amount");
        assertEq(keeper.balance, FEE, "the fee to the caller");
        assertEq(box.balance, 0, "the box is empty");
        assertTrue(bridge.closed(bridge.outSalt(o)));
        _assertBridgeEmpty();

        vm.expectRevert(PerpsBridge.Closed.selector);
        bridge.send(o, call, ciphertext);
    }

    /// @notice A rest below the vault's minimum shield stays in the box, and the send still goes through.
    function test_send_aDustRestStaysInTheBox() public {
        vm.skip(skipped);
        bytes memory call = _depositCall(perps, AMOUNT, 1);
        PerpsBridge.Out memory o = _out(call);
        address box = bridge.outAddress(o);
        vm.deal(box, AMOUNT + FEE + 1 gwei);
        vm.prank(keeper);
        assertEq(bridge.send(o, call, ciphertext), AMOUNT);
        assertEq(box.balance, 1 gwei);
        assertEq(keeper.balance, FEE);
        _assertBridgeEmpty();
    }

    /// @notice Only the calldata the box committed to is sent: another perps address, amount, broker or currency, or
    ///         one byte more, is refused, and the box keeps its funds.
    function test_send_refusesAnyOtherCall() public {
        vm.skip(skipped);
        bytes memory call = _depositCall(perps, AMOUNT, 1);
        PerpsBridge.Out memory o = _out(call);
        address box = bridge.outAddress(o);
        vm.deal(box, AMOUNT + FEE);

        bytes[] memory others = new bytes[](6);
        others[0] = _depositCall(makeAddr("thief"), AMOUNT, 1);
        others[1] = _depositCall(perps, AMOUNT - 1, 1);
        others[2] = _depositCall(perps, AMOUNT, 0);
        others[3] =
            abi.encodeWithSignature("depositFor(address,address,uint256,uint256)", USDT, perps, AMOUNT, uint256(1));
        others[4] = bytes.concat(call, hex"00");
        others[5] = abi.encodeWithSignature("depositNative(uint256)", uint256(1));
        for (uint256 k; k < others.length; ++k) {
            vm.expectRevert(PerpsBridge.WrongCall.selector);
            vm.prank(keeper);
            bridge.send(o, others[k], ciphertext);
        }
        assertEq(box.balance, AMOUNT + FEE);
        assertFalse(bridge.closed(bridge.outSalt(o)));
    }

    /// @notice A box that committed to a call Aster refuses (its amount is not the box's, so not the value) cannot be
    ///         sent; after its deadline it refunds the whole box: the fee to the caller, the rest a note.
    function test_aCallAsterRefuses_endsInTheRefund() public {
        vm.skip(skipped);
        bytes memory call = _depositCall(perps, AMOUNT - 1, 1);
        PerpsBridge.Out memory o = _out(call);
        address box = bridge.outAddress(o);
        uint256 paid = _exitNative(box, AMOUNT + FEE);

        vm.expectRevert(
            abi.encodeWithSelector(
                PerpsBridge.CallFailed.selector,
                abi.encodeWithSignature("AmountIllegal(uint256,uint256)", AMOUNT - 1, AMOUNT)
            )
        );
        bridge.send(o, call, ciphertext);
        _refundsInFull(o, call, box, paid);
    }

    /// @notice Aster's admin Safe removing native BNB (`removeToken(NATIVE)`, X5) makes `depositFor` revert: the send
    ///         fails, the funds stay in the box, and after the deadline the box refunds in full into a note.
    function test_asterRemovingBnb_endsInTheRefund() public {
        vm.skip(skipped);
        bytes memory call = _depositCall(perps, AMOUNT, 1);
        PerpsBridge.Out memory o = _out(call);
        address box = bridge.outAddress(o);
        uint256 paid = _exitNative(box, AMOUNT + FEE);

        vm.prank(ASTER_SAFE);
        (bool ok,) = ASTER_VAULT.call(abi.encodeWithSignature("removeToken(address)", ASTER_NATIVE));
        assertTrue(ok, "the Safe holds Aster's ADMIN_ROLE");

        vm.expectRevert(
            abi.encodeWithSelector(
                PerpsBridge.CallFailed.selector, abi.encodeWithSignature("CurrencyNotSupport(address)", ASTER_NATIVE)
            )
        );
        vm.prank(keeper);
        bridge.send(o, call, ciphertext);
        assertEq(box.balance, paid, "the funds wait in the box");

        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.NotYet.selector, o.deadline));
        bridge.refund(o, ciphertext);
        _refundsInFull(o, call, box, paid);
    }

    /// @notice Aster's vault reverting on anything (its code replaced here) ends the same way.
    function test_aRevertingAster_endsInTheRefund() public {
        vm.skip(skipped);
        bytes memory call = _depositCall(perps, AMOUNT, 1);
        PerpsBridge.Out memory o = _out(call);
        address box = bridge.outAddress(o);
        uint256 paid = _exitNative(box, AMOUNT + FEE);

        vm.etch(ASTER_VAULT, hex"60006000fd"); // PUSH1 0 PUSH1 0 REVERT
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.CallFailed.selector, bytes("")));
        bridge.send(o, call, ciphertext);
        _refundsInFull(o, call, box, paid);
    }

    function _refundsInFull(PerpsBridge.Out memory o, bytes memory call, address box, uint256 paid) internal {
        uint256 asterBefore = ASTER_VAULT.balance;
        vm.warp(uint256(o.deadline) + 1);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.Expired.selector, o.deadline));
        bridge.send(o, call, ciphertext);

        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.refund(o, ciphertext), paid - FEE);
        _assertNote(vm.getRecordedLogs(), address(0), paid - FEE);
        assertEq(keeper.balance, FEE, "the fee to the caller");
        assertEq(box.balance, 0);
        assertEq(ASTER_VAULT.balance, asterBefore, "Aster took nothing");
        _assertBridgeEmpty();
    }

    // --------------------------------------------------------------
    // In: Aster's withdrawals back into the vault
    // --------------------------------------------------------------

    /// @notice What the perps address sends back to an In box becomes one note: BNB at once, USDT once the vault lists
    ///         it, exactly the amount sent less the fee.
    function test_inBoxes_completeBnbAndUsdtIntoNotes() public {
        vm.skip(skipped);
        PerpsBridge.In memory i = _in(address(0), 0.01 ether, FEE);
        address box = bridge.inAddress(i);
        vm.deal(perps, 1 ether);
        vm.prank(perps);
        (bool ok,) = box.call{value: 0.0148 ether}("");
        assertTrue(ok);
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(i, ciphertext), 0.0148 ether - FEE);
        _assertNote(vm.getRecordedLogs(), address(0), 0.0148 ether - FEE);
        assertEq(keeper.balance, FEE);

        // Before the listing, no USDT box can be made.
        PerpsBridge.In memory t = _in(USDT, 10 ether, 0.1 ether);
        vm.expectRevert(abi.encodeWithSelector(PerpsBridge.AssetNotListed.selector, USDT));
        bridge.inAddress(t);

        _listUsdt();
        address tokenBox = bridge.inAddress(t);
        deal(USDT, perps, 25 ether);
        vm.prank(perps);
        assertTrue(IERC20(USDT).transfer(tokenBox, 25 ether));
        uint256 vaultBefore = IERC20(USDT).balanceOf(address(VAULT));
        vm.recordLogs();
        vm.prank(keeper);
        assertEq(bridge.complete(t, ciphertext), 24.9 ether);
        _assertNote(vm.getRecordedLogs(), USDT, 24.9 ether);
        assertEq(IERC20(USDT).balanceOf(address(VAULT)), vaultBefore + 24.9 ether, "the vault holds exactly the note");
        assertEq(IERC20(USDT).balanceOf(keeper), 0.1 ether);
        assertEq(IERC20(USDT).balanceOf(tokenBox), 0);
        _assertBridgeEmpty();
    }

    /// @notice A USDT completion leaving less than USDT's minimum shield makes no note: the rest stays in the box.
    function test_inBox_usdtBelowTheMinimumStaysInTheBox() public {
        vm.skip(skipped);
        _listUsdt();
        PerpsBridge.In memory t = _in(USDT, 1 ether, 0.5 ether);
        address tokenBox = bridge.inAddress(t);
        deal(USDT, tokenBox, 1.1 ether);
        vm.warp(uint256(t.deadline) + bridge.LATE_GRACE() + 1);
        vm.prank(keeper);
        assertEq(bridge.complete(t, ciphertext), 0, "no note");
        assertEq(IERC20(USDT).balanceOf(keeper), 0.5 ether);
        assertEq(IERC20(USDT).balanceOf(tokenBox), 0.6 ether, "the rest waits in the box");
        _assertBridgeEmpty();
    }
}
