// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {DepositFactory} from "../src/deposit/DepositFactory.sol";
import {PrivateVault} from "../src/PrivateVault.sol";
import {ForkDeployment} from "./utils/ForkDeployment.sol";

/// @notice The factory against a vault deployed fresh on a BNB Chain fork: a deposit address paid in plain BNB becomes
///         a note, shielded by the factory, with the note's ciphertext in the vault's event.
/// @dev Forks the latest block of BSC_RPC (default PublicNode's). SKIP_FORK=true skips the suite.
contract DepositFactoryForkTest is Test {
    address internal vault;

    event NoteAdded(uint256 indexed index, uint256 commitment, bytes ciphertext);
    event Shielded(address indexed from, uint256 indexed index, uint256 amount);

    DepositFactory internal factory;
    address internal user = makeAddr("user");
    address internal keeper = makeAddr("keeper");

    bool internal skipped;

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")));
        address admin = makeAddr("admin");
        vault = address(ForkDeployment.vault(admin, makeAddr("collector")));
        bytes memory init = abi.encodeCall(DepositFactory.initialize, (vault, admin, admin, admin, 100 ether));
        factory = DepositFactory(payable(address(new ERC1967Proxy(address(new DepositFactory()), init))));
    }

    function test_aPaidAddressBecomesANote() public {
        vm.skip(skipped);
        bytes memory ciphertext = new bytes(PrivateVault(payable(vault)).NOTE_CIPHERTEXT_LENGTH());
        for (uint256 i; i < ciphertext.length; i++) {
            ciphertext[i] = bytes1(uint8(i));
        }
        DepositFactory.Deposit memory d = DepositFactory.Deposit({
            stub: uint256(keccak256("a stub")) >> 8, // below the field
            ciphertextHash: keccak256(ciphertext),
            amount: 0.05 ether,
            fee: 0.0005 ether,
            refundAddress: user,
            deadline: uint64(block.timestamp + 1 days)
        });
        address box = factory.addressOf(d);
        // A bridge delivers plain BNB to the address.
        vm.deal(box, 0.0505 ether);
        uint256 backing = vault.balance;

        vm.recordLogs();
        vm.prank(keeper);
        uint256 gasBefore = gasleft();
        factory.complete(d, ciphertext);
        uint256 gasUsed = gasBefore - gasleft();
        emit log_named_uint("complete() gas", gasUsed);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool shielded;
        bool noted;
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter != vault) continue;
            if (logs[i].topics[0] == Shielded.selector) {
                assertEq(address(uint160(uint256(logs[i].topics[1]))), address(factory), "shielded by the factory");
                assertEq(abi.decode(logs[i].data, (uint256)), 0.05 ether);
                shielded = true;
            }
            if (logs[i].topics[0] == NoteAdded.selector) {
                (, bytes memory c) = abi.decode(logs[i].data, (uint256, bytes));
                assertEq(c, ciphertext, "the note's ciphertext, for the owner's scan");
                noted = true;
            }
        }
        assertTrue(shielded && noted);
        assertEq(vault.balance, backing + 0.05 ether);
        assertEq(keeper.balance, 0.0005 ether);
        assertEq(box.balance, 0);
        assertEq(address(factory).balance, 0);
    }
}
