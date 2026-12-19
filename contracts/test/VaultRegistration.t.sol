// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {VaultFixture, FIELD} from "./utils/VaultFixture.sol";

/// @dev A smart wallet that approves exactly the digests its owner approved.
contract MockSmartWallet is IERC1271 {
    mapping(bytes32 => bool) public approved;

    function approve(bytes32 digest) external {
        approved[digest] = true;
    }

    function isValidSignature(bytes32 digest, bytes calldata) external view returns (bytes4) {
        return approved[digest] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// @notice The key registry: direct registration, and registration for someone else with an EIP-712 signature from
///         an EOA or an ERC-1271 wallet.
contract VaultRegistrationTest is Test {
    bytes32 constant REGISTER_TYPEHASH =
        keccak256("Register(address owner,uint256 opk,bytes32 viewKey,uint256 nonce,uint256 deadline)");

    PrivateVault vault;

    event KeysRegistered(address indexed owner, uint256 opk, bytes32 viewKey);

    function setUp() public {
        vault = VaultFixture.deploy(address(this), makeAddr("entryPoint"), makeAddr("collector"), 10 ether).vault;
    }

    function _digest(address owner, uint256 opk, bytes32 viewKey, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        (, string memory name, string memory version, uint256 chainId, address verifying,,) = vault.eip712Domain();
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifying
            )
        );
        bytes32 structHash = keccak256(abi.encode(REGISTER_TYPEHASH, owner, opk, viewKey, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function testFuzz_registerStoresTheKeys(address owner, uint256 opk, bytes32 viewKey) public {
        opk = bound(opk, 1, FIELD - 1);
        vm.expectEmit(address(vault));
        emit KeysRegistered(owner, opk, viewKey);
        vm.prank(owner);
        vault.register(opk, viewKey);
        (uint256 storedOpk, bytes32 storedView) = vault.keysOf(owner);
        assertEq(storedOpk, opk);
        assertEq(storedView, viewKey);
    }

    function testFuzz_registerRejectsKeysOutsideTheField(uint256 opk) public {
        opk = opk % 2 == 0 ? 0 : bound(opk, FIELD, type(uint256).max);
        vm.expectRevert(PrivateVault.NotAFieldElement.selector);
        vault.register(opk, bytes32(0));
    }

    function test_nameIsTheEip712DomainName() public view {
        (, string memory name, string memory version,, address verifying,,) = vault.eip712Domain();
        assertEq(name, "stealth");
        assertEq(version, "1");
        assertEq(verifying, address(vault));
    }

    function testFuzz_registerForWithAnEoaSignature(uint256 key, uint256 opk, bytes32 viewKey, uint256 deadline)
        public
    {
        key = bound(key, 1, 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140);
        opk = bound(opk, 1, FIELD - 1);
        deadline = bound(deadline, block.timestamp, type(uint64).max);
        address owner = vm.addr(key);
        bytes memory sig = _sign(key, _digest(owner, opk, viewKey, 0, deadline));

        vm.prank(makeAddr("relayer")); // anyone may submit it
        vault.registerFor(owner, opk, viewKey, deadline, sig);
        (uint256 storedOpk,) = vault.keysOf(owner);
        assertEq(storedOpk, opk);
        assertEq(vault.registerNonces(owner), 1);

        // The same signature cannot be replayed: the nonce moved on.
        vm.expectRevert(PrivateVault.InvalidSignature.selector);
        vault.registerFor(owner, opk, viewKey, deadline, sig);
    }

    function testFuzz_registerForRejectsAnotherSigner(uint256 key, uint256 otherKey, uint256 opk) public {
        key = bound(key, 1, 1e70);
        otherKey = bound(otherKey, 1, 1e70);
        vm.assume(key != otherKey);
        opk = bound(opk, 1, FIELD - 1);
        address owner = vm.addr(key);
        bytes memory sig = _sign(otherKey, _digest(owner, opk, bytes32(0), 0, block.timestamp));
        vm.expectRevert(PrivateVault.InvalidSignature.selector);
        vault.registerFor(owner, opk, bytes32(0), block.timestamp, sig);
    }

    function testFuzz_registerForRejectsChangedKeys(uint256 opk, uint256 otherOpk) public {
        opk = bound(opk, 1, FIELD - 1);
        otherOpk = bound(otherOpk, 1, FIELD - 1);
        vm.assume(opk != otherOpk);
        uint256 key = 0xA11CE;
        bytes memory sig = _sign(key, _digest(vm.addr(key), opk, bytes32(0), 0, block.timestamp));
        vm.expectRevert(PrivateVault.InvalidSignature.selector);
        vault.registerFor(vm.addr(key), otherOpk, bytes32(0), block.timestamp, sig);
    }

    function testFuzz_registerForRejectsAnExpiredSignature(uint256 late) public {
        late = bound(late, 1, 365 days);
        uint256 key = 0xA11CE;
        uint256 deadline = block.timestamp;
        bytes memory sig = _sign(key, _digest(vm.addr(key), 1, bytes32(0), 0, deadline));
        vm.warp(deadline + late);
        vm.expectRevert(PrivateVault.SignatureExpired.selector);
        vault.registerFor(vm.addr(key), 1, bytes32(0), deadline, sig);
    }

    function test_registerForWithAnErc1271Wallet() public {
        MockSmartWallet wallet = new MockSmartWallet();
        bytes32 digest = _digest(address(wallet), 42, bytes32(uint256(7)), 0, block.timestamp);

        vm.expectRevert(PrivateVault.InvalidSignature.selector);
        vault.registerFor(address(wallet), 42, bytes32(uint256(7)), block.timestamp, "");

        wallet.approve(digest);
        vault.registerFor(address(wallet), 42, bytes32(uint256(7)), block.timestamp, "");
        (uint256 storedOpk,) = vault.keysOf(address(wallet));
        assertEq(storedOpk, 42);
    }

    function test_reRegistrationReplacesTheKeys() public {
        vault.register(1, bytes32(uint256(1)));
        vault.register(2, bytes32(uint256(2)));
        (uint256 opk, bytes32 viewKey) = vault.keysOf(address(this));
        assertEq(opk, 2);
        assertEq(viewKey, bytes32(uint256(2)));
    }
}
