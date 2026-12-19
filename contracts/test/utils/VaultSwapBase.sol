// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {PrivateVault} from "../../src/PrivateVault.sol";
import {PackedUserOperation} from "../../src/interfaces/IERC4337.sol";
import {NoteHash} from "../../src/libraries/NoteHash.sol";
import {SwapLib} from "../../src/libraries/SwapLib.sol";
import {IVenueAdapter} from "../../src/terminal/IVenueAdapter.sol";
import {TerminalRouter} from "../../src/terminal/TerminalRouter.sol";
import {MockAdapter} from "../mocks/MockAdapter.sol";
import {MockERC20} from "../mocks/MockTokens.sol";
import {VaultFixture} from "./VaultFixture.sol";
import {VaultTestBase} from "./VaultTestBase.sol";

/// @dev The vault of VaultTestBase with the terminal in place, through its real router and a mock launchpad that pays
///      par by default: a first note of 100 HYPE, and a token the launchpad recognises, not yet listed.
abstract contract VaultSwapBase is VaultTestBase {
    uint256 constant MAX_SWAP_IN = 100 ether;
    /// @dev Enough for a settlement and for a refund. Real numbers are in VaultSwapFork.t.sol.
    uint128 constant SWAP_CALL_GAS = 3_000_000;
    uint256 constant SWAP_GAS_FEE = 0.01 ether;
    uint256 constant STUB = 777;
    uint48 constant TTL = 1 hours;
    /// @dev The `swaps` mapping inside the swap state.
    uint256 constant SWAPS_SLOT = SWAP_STATE_SLOT + 3;

    TerminalRouter router;
    MockAdapter adapter;
    MockERC20 token;
    address team = makeAddr("team");

    function setUp() public virtual override {
        // A realistic clock: at forge's default of 1, no 24-hour window would ever roll.
        vm.warp(1_800_000_000);
        super.setUp();
        TerminalRouter impl = new TerminalRouter();
        bytes memory init = abi.encodeCall(TerminalRouter.initialize, (address(vault), address(this), address(this)));
        router = TerminalRouter(payable(address(new ERC1967Proxy(address(impl), init))));
        adapter = new MockAdapter();
        router.addAdapter(adapter);
        token = new MockERC20();
        adapter.setListed(address(token), true);
        vm.deal(address(adapter), 10_000 ether);
        vault.setSwapRouter(address(router));
        vault.setSwapLimits(MAX_SWAP_IN, 0.05 ether);
        vault.setTokenFeeRecipient(team);
    }

    // --------------------------------------------------------------
    // Builders
    // --------------------------------------------------------------

    function _order(address assetOut, uint256 minOut) internal view returns (SwapLib.SwapOrder memory o) {
        o.assetOut = assetOut;
        o.minOut = minOut;
        o.deadline = uint48(block.timestamp) + TTL;
        o.stub = STUB;
        o.ciphertext = abi.encodePacked(hex"c1f3", new bytes(vault.NOTE_CIPHERTEXT_LENGTH() - 2));
    }

    /// @dev A buy: `amountIn` HYPE into the swap, `gasFee` on top, as `transact` or the ERC-4337 path expects.
    function _buyTx(uint256 nf, uint256 amountIn, uint256 gasFee, SwapLib.SwapOrder memory o)
        internal
        view
        returns (PrivateVault.Transaction memory)
    {
        return VaultFixture.exitTx(
            vault, nf, amountIn + gasFee, gasFee, address(vault), address(vault), abi.encode(uint256(SWAP_CALL_GAS), o)
        );
    }

    /// @dev A sale: `amountIn` of the token into the swap, `gasFee` HYPE out of the fee pair.
    function _sellTx(uint256 nf, address tokenIn, uint256 amountIn, uint256 gasFee, SwapLib.SwapOrder memory o)
        internal
        view
        returns (PrivateVault.Transaction memory)
    {
        return VaultFixture.tokenTx(
            vault, nf, tokenIn, amountIn, gasFee, address(vault), address(vault), abi.encode(uint256(SWAP_CALL_GAS), o)
        );
    }

    /// @dev The same as a direct `transact`: no caller, no gas fee.
    function _direct(PrivateVault.Transaction memory t) internal pure returns (PrivateVault.Transaction memory) {
        t.ext.caller = address(0);
        if (t.exitAsset == address(0)) t.exitAmount -= t.ext.gasFee;
        else t.feeAmount = 0;
        t.ext.gasFee = 0;
        return t;
    }

    function _swapOp(PrivateVault.Transaction memory t) internal view returns (PackedUserOperation memory) {
        return VaultFixture.userOp(vault, t, VERIFICATION_GAS, SWAP_CALL_GAS, PRE_VERIFICATION_GAS, GAS_PRICE);
    }

    /// @dev Lists `tokenIn` and shields `amount` of it, for a sale.
    function _listAndShield(MockERC20 tokenIn, uint256 amount) internal {
        (bool listed,,,,) = vault.tokenConfig(address(tokenIn));
        if (!listed) vault.listToken(address(tokenIn), 5_000_000 ether, 25_000_000 ether);
        tokenIn.mint(address(this), amount);
        tokenIn.approve(address(vault), amount);
        vault.shieldToken(address(tokenIn), amount, 456, VaultFixture.noteCiphertext());
    }

    // --------------------------------------------------------------
    // Reads
    // --------------------------------------------------------------

    function _pendingSwapTotal() internal view returns (uint256 pending) {
        (,,, pending,) = vault.swapState();
    }

    /// @dev The vault keeps no view of a record (it had to shed code; wallets read `SwapRecorded`), so tests read its
    ///      first slot: assetIn, then deadline at byte 20, then recordedAt at byte 26.
    function _recordDeadline(uint256 id) internal view returns (uint48) {
        bytes32 word = vm.load(address(vault), keccak256(abi.encode(id, SWAPS_SLOT)));
        return uint48(uint256(word) >> 160);
    }

    function _hasRecord(uint256 id) internal view returns (bool) {
        return _recordDeadline(id) != 0;
    }

    function _bookOf(address t) internal view returns (PrivateVault.TokenBook memory b) {
        (b.backing, b.pendingExits, b.feesAccrued, b.windowStart, b.windowOut, b.pendingSwaps) = vault.tokenBook(t);
    }

    function _commitment(uint256 stub, uint256 amount, address asset) internal view returns (uint256) {
        return NoteHash.commitment(IPoseidon2(address(vault.hasher())), vault.hasher4(), stub, amount, asset);
    }

    /// @dev Every unit of the token the vault holds backs a note, is reserved, or is a fee.
    function _assertTokenBooks(address t) internal view {
        PrivateVault.TokenBook memory b = _bookOf(t);
        assertEq(
            IERC20(t).balanceOf(address(vault)),
            b.backing + b.pendingExits + b.pendingSwaps + b.feesAccrued,
            "token balance == backing + pending exits + pending swaps + fees"
        );
    }

    /// @dev The commitment of the last NoteAdded recorded, and its index.
    function _lastNote() internal returns (uint256 index, uint256 commitment) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(vault) && logs[i].topics[0] == PrivateVault.NoteAdded.selector) {
                index = uint256(logs[i].topics[1]);
                (commitment,) = abi.decode(logs[i].data, (uint256, bytes));
                found = true;
            }
        }
        assertTrue(found, "no NoteAdded");
    }

    function _noRouter() internal pure returns (IVenueAdapter) {
        return IVenueAdapter(address(0));
    }
}
