// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";

import {Deploy} from "../script/Deploy.s.sol";
import {PrivateVault} from "../src/PrivateVault.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";
import {IEntryPoint} from "../src/interfaces/IERC4337.sol";
import {MockVerifier} from "./mocks/MockVerifier.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

/// Exposes the check of the vault record deployFees copies into the deploy record.
contract DeployVaultRecordHarness is Deploy {
    function checkVaultRecord(Deployed memory d, Planned memory p) external {
        _checkVaultRecord(d, p);
    }

    function hasherCode() external view returns (bytes memory) {
        return _hasherCode();
    }

    function hasher4Code() external view returns (bytes memory) {
        return _hasher4Code();
    }
}

/// @notice deployFees copies the vault, its implementation, verifier and hashers from `<chainId>.vault.json` into the
///         deploy record only once each is checked as `run` checks it (review of the fee contracts, finding 5).
contract DeployVaultRecordTest is Test {
    address constant ENTRY_POINT = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;

    DeployVaultRecordHarness harness;
    Deploy.Deployed d;
    Deploy.Planned p;

    function setUp() public {
        harness = new DeployVaultRecordHarness();
        d.hasher = _create(harness.hasherCode());
        d.hasher4 = _create(harness.hasher4Code());
        d.verifier = address(new MockVerifier());
        (d.vault, d.implementation) = _vault("stealth");
        p.vault = d.vault;
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly ("memory-safe") {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0));
    }

    /// @dev A vault behind its proxy, on the recorded verifier and hashers, its implementation named `name`.
    function _vault(string memory name) internal returns (address vault, address impl) {
        impl = address(
            new PrivateVault(
                name,
                MockVerifier(d.verifier),
                IPoseidon2(d.hasher),
                IPoseidon2Hash4(d.hasher4),
                IEntryPoint(ENTRY_POINT)
            )
        );
        vault =
            address(VaultFixture.proxied(PrivateVault(payable(impl)), 10 ether, makeAddr("collector"), address(this)));
    }

    function test_aRecordNamingAnotherVaultIsRefused() public {
        p.vault = makeAddr("the planned vault");
        vm.expectRevert(bytes("deployFees: the vault record names another vault"));
        harness.checkVaultRecord(d, p);
    }

    function test_aRecordNamingAnotherImplementationIsRefused() public {
        (, d.implementation) = _vault("stealth");
        vm.expectRevert(bytes("deployFees: the vault's implementation is not the recorded one"));
        harness.checkVaultRecord(d, p);
    }

    function test_aRecordNamingOtherHashersIsRefused() public {
        d.hasher4 = _create(harness.hasher4Code());
        vm.expectRevert(bytes("deployFees: the vault's verifier or hashers are not the recorded ones"));
        harness.checkVaultRecord(d, p);
    }

    /// @notice An implementation that is not this repository's build with the recorded wiring is refused: here one
    ///         built under another name, which moves its EIP-712 domain.
    function test_anImplementationOtherThanThisBuildIsRefused() public {
        (d.vault, d.implementation) = _vault("another name");
        p.vault = d.vault;
        vm.expectRevert(bytes("deployFees: the vault's implementation has another EntryPoint or name (TOKEN_NAME)"));
        harness.checkVaultRecord(d, p);
    }

    /// @notice An implementation whose code differs from this repository's build by one byte is refused.
    function test_anImplementationWithOtherCodeIsRefused() public {
        bytes memory code = d.implementation.code;
        code[code.length - 1] ^= 0x01;
        address other = makeAddr("another implementation");
        vm.etch(other, code);
        vm.store(
            d.vault,
            0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc,
            bytes32(uint256(uint160(other)))
        );
        d.implementation = other;
        vm.expectRevert(bytes("deployFees: the vault's implementation is not this repository's build"));
        harness.checkVaultRecord(d, p);
    }

    /// @notice The genuine implementation passes every check up to the verifier's, which this record's mock fails.
    function test_theGenuineImplementationPassesUpToTheVerifier() public {
        vm.expectRevert(bytes("verifier: not the 10,000-run build of this repository"));
        harness.checkVaultRecord(d, p);
    }
}
