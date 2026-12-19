// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";

import {PrivateVault} from "../../src/PrivateVault.sol";
import {NoteHash} from "../../src/libraries/NoteHash.sol";
import {PerpsBridge, IPerpsVault} from "../../src/perps/PerpsBridge.sol";
import {MockERC20} from "../mocks/MockTokens.sol";
import {MockRelay} from "../mocks/PerpsMocks.sol";
import {VaultFixture} from "./VaultFixture.sol";

/// @dev The bridge in front of a real PrivateVault (with a verifier that accepts every proof), so every shield and every
///      exit goes through the vault's own code: its stub and amount checks, its exit fee, its thresholds and its holds.
///      Two mock Relay depositories are the bridge's targets. The vault's BNB threshold is ForkDeployment's, and a mock
///      token with 18 decimals stands in for STEALTH, listed with ForkDeployment's STEALTH limits: the asset an In box
///      may expect besides BNB, and the one a stray token transfer or exit brings to a box.
abstract contract PerpsFixture is Test {
    uint256 constant THRESHOLD = 140 ether;
    uint256 constant TOKEN_THRESHOLD = 5_000_000 ether;
    uint256 constant TOKEN_CAP = 25_000_000 ether;
    uint256 constant STUB = 0x1234;
    uint256 constant REFUND_STUB = 0x5678;
    bytes32 constant ID = keccak256("relay request");
    /// @dev The salt of every box\'s owner hash: the SDK derives it from the user\'s perps key.
    bytes32 constant OWNER_SALT = keccak256("perps owner salt");

    PrivateVault vault;
    PerpsBridge implementation;
    PerpsBridge bridge;
    MockRelay relay;
    MockRelay depository;
    /// @dev Stands in for STEALTH, the token the vault lists on BNB Chain.
    MockERC20 token;

    address admin = makeAddr("admin");
    address keeper = makeAddr("keeper");
    address perps = makeAddr("perps");
    address stranger = makeAddr("stranger");
    bytes ciphertext = abi.encodePacked(hex"c1fe", new bytes(303), hex"ab");

    uint256 nextNullifier = 1_000;

    function setUp() public virtual {
        vault = VaultFixture.deploy(admin, makeAddr("entryPoint"), makeAddr("collector"), THRESHOLD).vault;
        token = new MockERC20();
        vm.prank(admin);
        vault.listToken(address(token), TOKEN_THRESHOLD, TOKEN_CAP);
        // Notes to exit from.
        vm.deal(address(this), 10_000 ether);
        vault.shield{value: 2_000 ether}(1, VaultFixture.noteCiphertext());
        token.mint(address(this), 100_000_000 ether);
        token.approve(address(vault), type(uint256).max);
        vault.shieldToken(address(token), 10_000_000 ether, 2, VaultFixture.noteCiphertext());

        relay = new MockRelay();
        depository = new MockRelay();
        implementation = new PerpsBridge(IPerpsVault(address(vault)));
        bridge = _proxy(implementation, admin, admin, admin);
    }

    /// @dev This contract calls the closings in many tests and takes their fee.
    receive() external payable {}

    function _proxy(PerpsBridge impl, address admin_, address upgrader, address guardian)
        internal
        returns (PerpsBridge)
    {
        address[] memory t = new address[](2);
        t[0] = address(relay);
        t[1] = address(depository);
        bytes memory init = abi.encodeCall(PerpsBridge.initialize, (admin_, upgrader, guardian, t));
        return PerpsBridge(payable(address(new ERC1967Proxy(address(impl), init))));
    }

    // --------------------------------------------------------------
    // Boxes
    // --------------------------------------------------------------

    /// @dev A box's address without the bridge's checks: where funds could be sent for a box it refuses to name.
    function _boxAt(PerpsBridge b, bytes32 salt) internal view returns (address) {
        return Create2.computeAddress(salt, b.boxCodeHash(), address(b));
    }

    /// @dev The depository's native deposit, as a Relay quote names it: the amount is the call's value, not in its data.
    function _nativeCall() internal pure returns (bytes memory) {
        return abi.encodeCall(MockRelay.depositNative, (ID));
    }

    /// @dev An Out box: `amount` of BNB into the mock depository.
    function _nativeOut(uint256 amount, uint256 fee) internal view returns (PerpsBridge.Out memory) {
        return _out(address(0), amount, fee, address(depository), _nativeCall());
    }

    function _out(address asset, uint256 amount, uint256 fee, address target, bytes memory data)
        internal
        view
        returns (PerpsBridge.Out memory)
    {
        return PerpsBridge.Out({
            asset: asset,
            amount: amount,
            fee: fee,
            target: target,
            callHash: keccak256(data),
            deadline: uint64(block.timestamp + 20 minutes),
            refundStub: REFUND_STUB,
            refundCiphertextHash: keccak256(ciphertext),
            ownerHash: keccak256(abi.encode(perps, OWNER_SALT))
        });
    }

    function _in(address asset, uint256 minAmount, uint256 fee) internal view returns (PerpsBridge.In memory) {
        return PerpsBridge.In({
            asset: asset,
            minAmount: minAmount,
            fee: fee,
            deadline: uint64(block.timestamp + 1 hours),
            stub: STUB,
            ciphertextHash: keccak256(ciphertext),
            ownerHash: keccak256(abi.encode(perps, OWNER_SALT))
        });
    }

    /// @dev Sends `amount` of `asset` to `to` from outside the vault, as a donation or as Relay delivering.
    function _give(address to, address asset, uint256 amount) internal {
        if (asset == address(0)) vm.deal(to, to.balance + amount);
        else MockERC20(asset).mint(to, amount);
    }

    // --------------------------------------------------------------
    // Vault exits
    // --------------------------------------------------------------

    function _nullifier() internal returns (uint256 nf) {
        nf = nextNullifier;
        nextNullifier += 3;
    }

    /// @dev Exits `gross` BNB out of the notes to `to`; returns the exit's id and what it pays after the 1% exit fee.
    ///      Paid at once unless held.
    function _exitNative(address to, uint256 gross) internal returns (uint256 id, uint256 net) {
        id = _nullifier();
        vault.transact(VaultFixture.exitTx(vault, id, gross, 0, to, address(0), ""), "");
        (, net) = vault.exitFeeOf(gross);
    }

    /// @dev The same for the listed token.
    function _exitToken(address to, uint256 gross) internal returns (uint256 id, uint256 net) {
        id = _nullifier();
        vault.transact(VaultFixture.tokenTx(vault, id, address(token), gross, 0, to, address(0), ""), "");
        (, net) = vault.exitFeeOf(gross);
    }

    /// @dev The smallest exit that pays at least `net` after the exit fee.
    function _grossFor(uint256 net) internal view returns (uint256 gross) {
        gross = net * 10_000 / 9_900;
        while (true) {
            (, uint256 n) = vault.exitFeeOf(gross);
            if (n >= net) return gross;
            ++gross;
        }
    }

    // --------------------------------------------------------------
    // Notes
    // --------------------------------------------------------------

    /// @dev The note the vault inserted in the recorded logs: by the bridge, for `stub`, `amount` of `asset`, with the
    ///      box's ciphertext. Fails if there is none.
    function _assertNote(Vm.Log[] memory logs, address asset, uint256 stub, uint256 amount) internal view {
        bytes32 shielded = asset == address(0)
            ? keccak256("Shielded(address,uint256,uint256)")
            : keccak256("TokenShielded(address,address,uint256,uint256)");
        bytes32 added = keccak256("NoteAdded(uint256,uint256,bytes)");
        bool seen;
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter != address(vault)) continue;
            if (logs[k].topics[0] == shielded) {
                assertEq(address(uint160(uint256(logs[k].topics[1]))), address(bridge), "shielded by the bridge");
                assertEq(abi.decode(logs[k].data, (uint256)), amount, "shielded amount");
                seen = true;
            } else if (logs[k].topics[0] == added && seen) {
                (uint256 cm, bytes memory c) = abi.decode(logs[k].data, (uint256, bytes));
                assertEq(cm, NoteHash.commitment(stub, amount, asset), "the note's commitment");
                assertEq(c, ciphertext, "the note's ciphertext");
                return;
            }
        }
        revert("no note from the vault");
    }

    function _assertNoNote(Vm.Log[] memory logs) internal view {
        for (uint256 k; k < logs.length; ++k) {
            if (logs[k].emitter == address(vault)) {
                assertTrue(logs[k].topics[0] != keccak256("NoteAdded(uint256,uint256,bytes)"), "a note was made");
            }
        }
    }

    /// @dev The bridge holds nothing between transactions, and leaves the vault no allowance after a token's note.
    function _assertBridgeEmpty() internal view {
        assertEq(address(bridge).balance, 0, "bridge BNB");
        assertEq(token.balanceOf(address(bridge)), 0, "bridge token");
        assertEq(token.allowance(address(bridge), address(vault)), 0, "allowance left to the vault");
    }
}
