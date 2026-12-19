// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

import {Deploy} from "../script/Deploy.s.sol";
import {PrivateVault} from "../src/PrivateVault.sol";
import {Poseidon2Hash4} from "../src/Poseidon2Hash4.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";
import {IEntryPoint} from "../src/interfaces/IERC4337.sol";
import {MockVerifier} from "./mocks/MockVerifier.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

/// Exposes the hasher steps of Deploy.run().
contract DeployHashersHarness is Deploy {
    function hasherCode() external view returns (bytes memory) {
        return _hasherCode();
    }

    function hasher4Code() external view returns (bytes memory) {
        return _hasher4Code();
    }

    function checkHasher(address hasher) external view {
        _checkHasher(hasher);
    }

    function checkHasher4(address hasher4) external view {
        _checkHasher4(hasher4);
    }

    function checkHasherComputes(address hasher) external view {
        _checkHasherComputes(hasher);
    }

    function checkHasher4Computes(address hasher4) external view {
        _checkHasher4Computes(hasher4);
    }

    function tenThousandRunArtifact(string memory file, string memory name) external view returns (string memory) {
        return _tenThousandRunArtifact(file, name);
    }

    function deployHashers() external returns (address hasher, address hasher4) {
        return _deployHashers(address(this), predict(address(this), block.chainid));
    }
}

/// @dev What a tampered out/ could deploy (review A4): Noir's known answers, and something else for every other input.
contract VectorsOnlyHasher {
    uint256 constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    function hash_2(uint256 a, uint256 b) external pure returns (uint256) {
        if (a == 1 && b == 2) return 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383;
        return uint256(keccak256(abi.encode(a, b))) % R;
    }

    function hash_3(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
        if (a == 1 && b == 2 && c == 3) return 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8;
        return uint256(keccak256(abi.encode(a, b, c))) % R;
    }

    function hash_4(uint256 a, uint256 b, uint256 c, uint256 d) external pure returns (uint256) {
        if (a == 1 && b == 2 && c == 3 && d == 4) {
            return 0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9;
        }
        return uint256(keccak256(abi.encode(a, b, c, d))) % R;
    }
}

/// @dev The real hash_2, and a wrong hash_3 except on Noir's vector: each hash is checked on its own.
contract WrongHash3 {
    IPoseidon2 immutable real;

    constructor(IPoseidon2 real_) {
        real = real_;
    }

    function hash_2(uint256 a, uint256 b) external view returns (uint256) {
        return real.hash_2(a, b);
    }

    function hash_3(uint256 a, uint256 b, uint256 c) external view returns (uint256) {
        if (a == 1 && b == 2 && c == 3) return real.hash_3(a, b, c);
        return real.hash_3(a, b, c + 1);
    }
}

/// @notice Deploy.run() deploys the two Poseidon2 hashers from their 10,000-run artifacts (audit triage G1). The script
///         imports the vault, so it is compiled at 200 runs, and it used to deploy the hashers of its own build: the same
///         hashes, about 6,000 gas dearer each, 25 hashes in a shield and at least 25 in a transaction.
contract DeployHashersTest is Test {
    /// @dev Noir's Poseidon2::hash vectors (noir-lang/poseidon v0.3.0, test/NoteHash.t.sol).
    uint256 constant HASH_2_OF_12 = 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383;
    uint256 constant HASH_3_OF_123 = 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8;
    uint256 constant HASH_4_OF_1234 = 0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9;

    DeployHashersHarness harness;
    address hasher;
    address hasher4;

    function setUp() public {
        harness = new DeployHashersHarness();
        hasher = _create(harness.hasherCode());
        hasher4 = _create(harness.hasher4Code());
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly ("memory-safe") {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0), "create");
    }

    function _hasherArtifact() internal view returns (string memory) {
        return harness.tenThousandRunArtifact("Poseidon2Yul.sol", "Poseidon2Yul_BN254");
    }

    function _hasher4Artifact() internal view returns (string memory) {
        return harness.tenThousandRunArtifact("Poseidon2Hash4.sol", "Poseidon2Hash4");
    }

    /// @notice What the script deploys runs exactly the 10,000-run artifacts, and not the 200-run build this test and the
    ///         script are compiled in.
    function test_hashersAreTheTenThousandRunArtifacts() public view {
        string memory a = _hasherArtifact();
        string memory a4 = _hasher4Artifact();
        assertEq(vm.parseJsonUint(a, ".metadata.settings.optimizer.runs"), 10_000);
        assertEq(vm.parseJsonUint(a4, ".metadata.settings.optimizer.runs"), 10_000);
        assertEq(hasher.code, vm.parseJsonBytes(a, ".deployedBytecode.object"));
        assertEq(hasher4.code, vm.parseJsonBytes(a4, ".deployedBytecode.object"));

        assertTrue(keccak256(hasher.code) != keccak256(type(Poseidon2Yul_BN254).runtimeCode), "not the 200-run build");
        assertTrue(keccak256(hasher4.code) != keccak256(type(Poseidon2Hash4).runtimeCode), "not the 200-run build");
        harness.checkHasher(hasher);
        harness.checkHasher4(hasher4);
    }

    function test_hashersComputeNoirsVectors() public view {
        assertEq(IPoseidon2(hasher).hash_2(1, 2), HASH_2_OF_12);
        assertEq(IPoseidon2(hasher).hash_3(1, 2, 3), HASH_3_OF_123);
        assertEq(IPoseidon2Hash4(hasher4).hash_4(1, 2, 3, 4), HASH_4_OF_1234);
    }

    /// @notice The same outputs as the 200-run build, for any input.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_sameHashesAsThe200RunBuild(uint256 a, uint256 b, uint256 c, uint256 d) public {
        IPoseidon2 old = IPoseidon2(address(new Poseidon2Yul_BN254()));
        IPoseidon2Hash4 old4 = new Poseidon2Hash4();
        assertEq(IPoseidon2(hasher).hash_2(a, b), old.hash_2(a, b));
        assertEq(IPoseidon2(hasher).hash_3(a, b, c), old.hash_3(a, b, c));
        assertEq(IPoseidon2Hash4(hasher4).hash_4(a, b, c, d), old4.hash_4(a, b, c, d));
    }

    /// @notice The byte comparison trusts the artifact in out/: what the hashers compute is checked apart, against Noir's
    ///         vectors and against poseidon2-evm's Solidity sponge compiled into the script, on pseudo-random inputs
    ///         (review A4). The real hashers pass; a contract that answers only the vectors, or gets one hash wrong, does
    ///         not.
    function test_computationChecksRefuseAHasherThatKnowsOnlyTheVectors() public {
        harness.checkHasherComputes(hasher);
        harness.checkHasher4Computes(hasher4);

        address fake = address(new VectorsOnlyHasher());
        assertEq(IPoseidon2(fake).hash_2(1, 2), HASH_2_OF_12);
        assertEq(IPoseidon2Hash4(fake).hash_4(1, 2, 3, 4), HASH_4_OF_1234);
        vm.expectRevert(bytes("hasher: hash_2 differs from the reference"));
        harness.checkHasherComputes(fake);
        vm.expectRevert(bytes("hasher4: hash_4 differs from the reference"));
        harness.checkHasher4Computes(fake);

        address wrong3 = address(new WrongHash3(IPoseidon2(hasher)));
        vm.expectRevert(bytes("hasher: hash_3 differs from the reference"));
        harness.checkHasherComputes(wrong3);
    }

    /// @notice The inputs change with the block, so no fixed table of answers covers them; the real hashers pass on any.
    /// forge-config: default.fuzz.runs = 64
    function testFuzz_realHashersPassOnAnyBlock(uint256 randao, uint64 blockNumber) public {
        vm.prevrandao(bytes32(randao));
        vm.roll(blockNumber);
        harness.checkHasherComputes(hasher);
        harness.checkHasher4Computes(hasher4);
    }

    function test_checksRefuseThe200RunBuild() public {
        address old = address(new Poseidon2Yul_BN254());
        vm.expectRevert(bytes("hasher: not the 10,000-run build of this repository"));
        harness.checkHasher(old);
        address old4 = address(new Poseidon2Hash4());
        vm.expectRevert(bytes("hasher4: not the 10,000-run build of this repository"));
        harness.checkHasher4(old4);
    }

    /// @dev A vault behind its proxy on the given hashers, with a verifier that accepts every proof.
    function _vault(address h, address h4) internal returns (PrivateVault v) {
        PrivateVault impl = new PrivateVault(
            "stealth", new MockVerifier(), IPoseidon2(h), IPoseidon2Hash4(h4), IEntryPoint(makeAddr("entry point"))
        );
        v = VaultFixture.proxied(impl, 10 ether, makeAddr("collector"), address(this));
    }

    /// @dev The gas of a 1 BNB shield, then of a transaction paying 0.5 BNB out at once.
    function _gas(PrivateVault v) internal returns (uint256 shieldGas, uint256 transactGas) {
        vm.deal(address(this), 1 ether);
        uint256 g = gasleft();
        v.shield{value: 1 ether}(123, VaultFixture.noteCiphertext());
        shieldGas = g - gasleft();
        PrivateVault.Transaction memory t =
            VaultFixture.exitTx(v, 1_000, 0.5 ether, 0, makeAddr("recipient"), address(0), "");
        g = gasleft();
        v.transact(t, "");
        transactGas = g - gasleft();
    }

    /// @notice A shield and a transaction on the hashers the script deployed before (its own 200-run build) and on
    ///         those it deploys now.
    function test_gasBeforeAndAfter() public {
        (uint256 shieldBefore, uint256 transactBefore) =
            _gas(_vault(address(new Poseidon2Yul_BN254()), address(new Poseidon2Hash4())));
        (uint256 shieldAfter, uint256 transactAfter) = _gas(_vault(hasher, hasher4));
        emit log_named_uint("shield, 200-run hashers", shieldBefore);
        emit log_named_uint("shield, 10,000-run hashers", shieldAfter);
        emit log_named_uint("transact, 200-run hashers", transactBefore);
        emit log_named_uint("transact, 10,000-run hashers", transactAfter);
        // 25 hashes in a shield, at least 25 in a transaction (its two pairs share their path from where they meet),
        // about 6,000 gas each.
        assertGt(shieldBefore - shieldAfter, 140_000, "shield");
        assertGt(transactBefore - transactAfter, 140_000, "transact");
    }

    /// @notice On a fork of BNB Chain, the script's own step: the tree hasher through CreateX at its planned address, the
    ///         four-input hasher beside it, both checked. SKIP_FORK=true skips it.
    function test_deployStepOnAFork() public {
        vm.skip(vm.envOr("SKIP_FORK", false));
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")));
        harness = new DeployHashersHarness();
        (address h, address h4) = harness.deployHashers();
        assertEq(h, harness.predict(address(harness), block.chainid).hasher, "planned address");
        assertEq(h.code, vm.parseJsonBytes(_hasherArtifact(), ".deployedBytecode.object"));
        assertEq(h4.code, vm.parseJsonBytes(_hasher4Artifact(), ".deployedBytecode.object"));
        assertEq(IPoseidon2(h).hash_2(1, 2), HASH_2_OF_12);
        assertEq(IPoseidon2Hash4(h4).hash_4(1, 2, 3, 4), HASH_4_OF_1234);
    }
}
