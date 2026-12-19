// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

/// @notice The gas of the vault's tree insertions, as a shield and a direct transaction pay it (audit triage G2, G3):
///         the average over 16 of each, interleaved, so that a transaction starts at every position modulo 4 and its two
///         pairs meet at different heights. The figures are logged; the bounds hold the savings measured when the zero
///         hashes became constants and a transaction's pairs went in one pass.
contract VaultTreeGasTest is Test {
    uint256 constant ROUNDS = 16;

    PrivateVault vault;

    function setUp() public {
        vault = VaultFixture.deploy(address(this), makeAddr("entry point"), makeAddr("collector"), 10 ether).vault;
        vm.deal(address(this), 1_000 ether);
    }

    /// @return shieldGas The average gas of a 1 HYPE shield.
    /// @return transactGas The average gas of a private send (nothing leaves the notes).
    function _measure() internal returns (uint256 shieldGas, uint256 transactGas) {
        for (uint256 i; i < ROUNDS; ++i) {
            uint256 g = gasleft();
            vault.shield{value: 1 ether}(i + 1, VaultFixture.noteCiphertext());
            shieldGas += g - gasleft();
            PrivateVault.Transaction memory t =
                VaultFixture.exitTx(vault, 1_000 + 3 * i, 0, 0, address(0), address(0), "");
            t.commitments = [100 + 4 * i, 101 + 4 * i, 102 + 4 * i, 103 + 4 * i];
            g = gasleft();
            vault.transact(t, "");
            transactGas += g - gasleft();
            // An odd number of pairs between transactions: the next one starts at the other position modulo 4.
            if (i % 2 == 0) vault.shield{value: 1 ether}(i + 50, VaultFixture.noteCiphertext());
        }
        shieldGas /= ROUNDS;
        transactGas /= ROUNDS;
    }

    function test_treeGas() public {
        (uint256 shieldGas, uint256 transactGas) = _measure();
        emit log_named_uint("shield, average gas", shieldGas);
        emit log_named_uint("transact, average gas", transactGas);
        // Before G3 and G2, on these hashers: 915,459 and 1,629,245.
        assertLt(shieldGas, 905_000, "shield");
        assertLt(transactGas, 1_050_000, "transact");
    }

    /// @notice The vault's initializer writes the tree's left siblings, so the first shield does not pay 23 writes from
    ///         zero to non-zero (about 390,000 gas) that later shields do not.
    function test_firstShieldPaysNoExtraWrites() public {
        uint256 g = gasleft();
        vault.shield{value: 1 ether}(1, VaultFixture.noteCiphertext());
        uint256 first = g - gasleft();
        g = gasleft();
        vault.shield{value: 1 ether}(2, VaultFixture.noteCiphertext());
        uint256 second = g - gasleft();
        emit log_named_uint("first shield", first);
        emit log_named_uint("second shield", second);
        assertLt(first, second + 100_000);
    }
}
