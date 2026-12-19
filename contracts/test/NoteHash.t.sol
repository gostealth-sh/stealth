// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {LibPoseidon2Yul} from "poseidon2-evm/bn254/yul/LibPoseidon2Yul.sol";
import {LibPoseidon2} from "poseidon2-evm/bn254/solidity/LibPoseidon2.sol";
import {Field} from "poseidon2-evm/bn254/solidity/Field.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

import {NoteHash} from "../src/libraries/NoteHash.sol";
import {LibPoseidon2Permutation} from "../src/libraries/LibPoseidon2Permutation.sol";
import {Poseidon2Hash4} from "../src/Poseidon2Hash4.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";

/// @dev Vectors printed by noir-lang/poseidon v0.3.0 (`Poseidon2::hash`) under the pinned nargo 1.0.0
///      (circuits/.toolchain), checked again on 2026-11-05 for the 3- and 4-input hashes.
///      If these break, the contracts and the circuits disagree on every commitment.
contract NoteHashTest is Test {
    uint256 constant FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    function test_poseidon2MatchesZero() public pure {
        assertEq(LibPoseidon2Yul.hash_1(1), 0x168758332d5b3e2d13be8048c8011b454590e06c44bce7f702f09103eef5a373);
        assertEq(LibPoseidon2Yul.hash_2(1, 2), 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383);
        assertEq(LibPoseidon2Yul.hash_3(1, 2, 3), 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8);
    }

    /// @dev Poseidon2::hash([..], 4) under the same toolchain.
    function test_hash4MatchesNoir() public {
        assertEq(
            LibPoseidon2Permutation.hash_4(1, 2, 3, 4),
            0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9
        );
        assertEq(
            LibPoseidon2Permutation.hash_4(0, 0, 0, 0),
            0x20be000d93b852c82d4e02c94e9e61fa3a0e79949aac3af4010620651d416134
        );
        assertEq(
            LibPoseidon2Permutation.hash_4(3, 77, 2 ether, 0x00dead0000000000000000000000000000000000be),
            0x1d50471dc0282b72bc9db942bcc911a2c93655c7814b8a7791edcc5eccd8650e
        );
        IPoseidon2Hash4 h4 = new Poseidon2Hash4();
        assertEq(h4.hash_4(1, 2, 3, 4), 0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9);
    }

    /// @dev The vectors of circuits/crates/note (docs/bnb/multi-asset.md, "Circuit v2: implementation notes"):
    ///      the same stub and shares as a HYPE note and as a note of token 0x7e57.
    function test_assetCommitmentMatchesTheCircuit() public {
        uint256 stub = NoteHash.stub(0xabcd, 55, 66);
        assertEq(stub, 0x1b23af13991d9f7082c8b222c9bf9fb32232a2b925497f247bc0d5b1ecf32ea5);
        assertEq(
            NoteHash.commitment(stub, 600_000_000, address(0)),
            0x0a1db26363d430eed47883287bbf4b8189ecb69ede808188accc7de9f95971cd
        );
        assertEq(NoteHash.commitment(stub, 600_000_000, address(0)), NoteHash.commitment(stub, 600_000_000));
        assertEq(
            NoteHash.commitment(stub, 600_000_000, address(0x7e57)),
            0x00bb1fc67f094a00dc4d33dc67910748b60430578736fdebeafda2b4cfc56dee
        );
        // And through the deployed hashers, as the vault computes it.
        IPoseidon2 h = IPoseidon2(address(new Poseidon2Yul_BN254()));
        IPoseidon2Hash4 h4 = new Poseidon2Hash4();
        assertEq(NoteHash.commitment(h, h4, stub, 600_000_000, address(0)), NoteHash.commitment(stub, 600_000_000));
        assertEq(
            NoteHash.commitment(h, h4, stub, 600_000_000, address(0x7e57)),
            0x00bb1fc67f094a00dc4d33dc67910748b60430578736fdebeafda2b4cfc56dee
        );
    }

    /// @dev Against poseidon2-evm's own Solidity sponge, an independent implementation of the same hash.
    /// forge-config: default.fuzz.runs = 64
    function testFuzz_hash4MatchesTheSoliditySponge(uint256 a, uint256 b, uint256 c, uint256 d) public pure {
        Field.Type[] memory inputs = new Field.Type[](4);
        inputs[0] = Field.Type.wrap(a % FIELD);
        inputs[1] = Field.Type.wrap(b % FIELD);
        inputs[2] = Field.Type.wrap(c % FIELD);
        inputs[3] = Field.Type.wrap(d % FIELD);
        assertEq(LibPoseidon2Permutation.hash_4(a, b, c, d), Field.Type.unwrap(LibPoseidon2.hash(inputs, 4, false)));
    }

    /// @dev The first word of the full-state permutation is exactly poseidon2-evm's `poseidon2_core`, and every word
    ///      is reduced.
    function testFuzz_permutationExtendsTheLibraryCore(uint256 s0, uint256 s1, uint256 s2, uint256 s3) public pure {
        (uint256 r0, uint256 r1, uint256 r2, uint256 r3) = LibPoseidon2Permutation.permute(s0, s1, s2, s3);
        assertEq(r0, LibPoseidon2Yul.poseidon2_core(s0, s1, s2, s3));
        assertLt(r1, FIELD);
        assertLt(r2, FIELD);
        assertLt(r3, FIELD);
    }

    /// @notice The poseidon2-evm hasher contract (the tree's hasher) has no hash_4: called with
    ///         four arguments it answers, without reverting, a hash of the first three under the IV of four. Token
    ///         commitments must never go through it; the vault's constructor refuses it as `hasher4`.
    function test_treeHasherAnswersFourArgumentsWrongly() public {
        IPoseidon2Hash4 wrong = IPoseidon2Hash4(address(new Poseidon2Yul_BN254()));
        uint256 answer = wrong.hash_4(1, 2, 3, 4);
        assertEq(answer, LibPoseidon2Yul.poseidon2_core(1, 2, 3, 4 << 64));
        assertTrue(answer != LibPoseidon2Permutation.hash_4(1, 2, 3, 4));
    }
}
