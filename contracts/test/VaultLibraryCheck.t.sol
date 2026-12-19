// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {Poseidon2Yul_BN254} from "poseidon2-evm/bn254/yul/Poseidon2Yul.sol";

import {ConfigureVault} from "../script/ConfigureVault.s.sol";
import {VaultLibraryCheck} from "../script/VaultLibraryCheck.sol";
import {PrivateVault} from "../src/PrivateVault.sol";
import {MockVerifier} from "./mocks/MockVerifier.sol";
import {VaultFixture} from "./utils/VaultFixture.sol";

/// @dev Code a misconfigured or hostile `libraries` setting could link in place of a vault library: it runs by
///      DELEGATECALL in the vault's storage, writes a slot of its choosing, and answers what a tree insertion returns.
contract RogueLibrary {
    fallback(bytes calldata) external payable returns (bytes memory) {
        assembly {
            sstore(0xdead, 1)
        }
        return abi.encode(uint32(0), uint32(2));
    }
}

/// @dev What ConfigureVault and VerifyTerminal read from a configured vault, as ConfigureVault configures it.
contract ConfiguredVaultStub {
    address public tokenFeeRecipient;
    address router;

    constructor(address recipient, address router_) {
        tokenFeeRecipient = recipient;
        router = router_;
    }

    function tokenConfig(address) external pure returns (bool, bool, uint256, uint256, uint256) {
        return (true, false, 5_000_000 ether, 25_000_000 ether, 1 ether);
    }

    function swapState() external view returns (address, bool, uint256, uint256, uint256) {
        return (router, false, 14 ether, 0, 0.007 ether);
    }
}

contract VaultLibraryCheckHarness is VaultLibraryCheck {
    function check(address implementation) external view returns (VaultLibraries memory) {
        return _checkVaultLibraries(implementation);
    }

    function libraries(address implementation) external view returns (VaultLibraries memory) {
        return _vaultLibraries(implementation);
    }
}

contract ConfigureVaultLibraryHarness is ConfigureVault {
    function checkAfter(Plan memory p) external view {
        _checkAfter(p);
    }
}

/// @dev VerifyTerminal's vault check, deployed from its own artifact (test/utils/VerifyTerminalHarness.sol): importing
///      VerifyTerminal here, next to the vault, would build it in the vault's 200-run profile, and its rebuilt adapters
///      would then differ from what DeployTerminal deploys.
interface IVerifyTerminalHarness {
    function checkVault(string memory record, address router) external view;
}

/// @notice Deploy, ConfigureVault and VerifyTerminal refuse a vault implementation linked to a library that is not this
///         repository's build of it (review A3): its code runs by DELEGATECALL in the vault's storage, and a `libraries`
///         setting links whatever sits at an address. Before, ConfigureVault and VerifyTerminal checked only that each
///         library had code, and Deploy did not look.
contract VaultLibraryCheckTest is Test {
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    string constant VAULT_ARTIFACT = "out/PrivateVault.sol/PrivateVault.json";

    VaultLibraryCheckHarness check;
    PrivateVault honest;
    string[4] names = ["SwapLib", "RegistrationLib", "AdminLib", "MerkleTreeLib"];

    function setUp() public {
        check = new VaultLibraryCheckHarness();
        honest = VaultFixture.implementation(
            new MockVerifier(), IPoseidon2(address(new Poseidon2Yul_BN254())), makeAddr("entry point")
        );
    }

    /// @dev `impl`'s code with every link to library `name` pointing to `lib` instead, at a new address.
    function _relink(address impl, string memory name, address lib) internal returns (address patched) {
        bytes memory code = impl.code;
        string memory artifact = vm.readFile(VAULT_ARTIFACT);
        string memory refs = string.concat(".deployedBytecode.linkReferences['src/libraries/", name, ".sol'].", name);
        for (uint256 i; vm.keyExistsJson(artifact, string.concat(refs, "[", vm.toString(i), "]")); ++i) {
            uint256 start = vm.parseJsonUint(artifact, string.concat(refs, "[", vm.toString(i), "].start"));
            for (uint256 j; j < 20; ++j) {
                code[start + j] = bytes20(lib)[j];
            }
        }
        patched = makeAddr(string.concat("implementation relinked to another ", name));
        vm.etch(patched, code);
    }

    function _libraryAt(VaultLibraryCheck.VaultLibraries memory libs, uint256 i) internal pure returns (address) {
        return [libs.swapLib, libs.registrationLib, libs.adminLib, libs.merkleTreeLib][i];
    }

    /// @notice The libraries forge links the vault to pass, and each has code.
    function test_theRepositorysLibrariesPass() public view {
        VaultLibraryCheck.VaultLibraries memory libs = check.check(address(honest));
        for (uint256 i; i < 4; ++i) {
            assertGt(_libraryAt(libs, i).code.length, 0, names[i]);
        }
    }

    /// @notice Each library, linked to foreign code, is refused by name.
    function test_aForeignLibraryIsRefused() public {
        address rogue = address(new RogueLibrary());
        for (uint256 i; i < 4; ++i) {
            address impl = _relink(address(honest), names[i], rogue);
            assertEq(_libraryAt(check.libraries(impl), i), rogue, "the relinked implementation names the rogue code");
            vm.expectRevert(bytes(string.concat("vault: its ", names[i], " is not this repository's")));
            check.check(impl);
        }
    }

    /// @notice The rogue code really runs in a vault's storage: its initializer already calls MerkleTreeLib.
    function test_aForeignMerkleTreeLibRunsInTheVaultsStorage() public {
        address impl = _relink(address(honest), "MerkleTreeLib", address(new RogueLibrary()));
        PrivateVault v =
            VaultFixture.proxied(PrivateVault(payable(impl)), 10 ether, makeAddr("collector"), address(this));
        assertEq(
            vm.load(address(v), bytes32(uint256(0xdead))), bytes32(uint256(1)), "the rogue library ran in the vault"
        );
    }

    /// @notice The real MerkleTreeLib of another build (the 10,000-run one other contracts link) is not the vault's.
    function test_anotherBuildOfTheLibraryIsRefused() public {
        address tenThousandRuns = deployCode("out/MerkleTreeLib.sol/MerkleTreeLib.json");
        address impl = _relink(address(honest), "MerkleTreeLib", tenThousandRuns);
        vm.expectRevert(bytes("vault: its MerkleTreeLib is not this repository's"));
        check.check(impl);
    }

    /// @notice An implementation that links one library to two addresses (one genuine) is refused, when the library is
    ///         linked at more than one place.
    function test_twoAddressesForOneLibraryAreRefused() public {
        string memory artifact = vm.readFile(VAULT_ARTIFACT);
        for (uint256 i; i < 4; ++i) {
            string memory refs =
                string.concat(".deployedBytecode.linkReferences['src/libraries/", names[i], ".sol'].", names[i]);
            if (!vm.keyExistsJson(artifact, string.concat(refs, "[1]"))) continue;
            bytes memory code = address(honest).code;
            uint256 start = vm.parseJsonUint(artifact, string.concat(refs, "[1].start"));
            bytes20 other = bytes20(address(new RogueLibrary()));
            for (uint256 j; j < 20; ++j) {
                code[start + j] = other[j];
            }
            address impl = makeAddr(string.concat("implementation linked to two ", names[i]));
            vm.etch(impl, code);
            vm.expectRevert(bytes(string.concat("vault: linked to two ", names[i])));
            check.libraries(impl);
        }
    }

    /// @dev A ConfigureVault plan for a configured vault stub whose implementation is `impl`.
    function _plan(address impl) internal returns (ConfigureVault.Plan memory p) {
        address router = makeAddr("router");
        p.vault = PrivateVault(payable(address(new ConfiguredVaultStub(makeAddr("recipient"), router))));
        p.token = makeAddr("token");
        p.router = router;
        p.recipient = makeAddr("recipient");
        p.tokenMinShield = 1 ether;
        p.implementation = impl;
        VaultLibraryCheck.VaultLibraries memory libs = check.libraries(impl);
        (p.swapLib, p.registrationLib, p.adminLib, p.merkleTreeLib) =
        (libs.swapLib, libs.registrationLib, libs.adminLib, libs.merkleTreeLib);
    }

    /// @notice ConfigureVault's checks after the broadcast: the real libraries pass, a foreign MerkleTreeLib does not.
    function test_configureVaultRefusesAForeignLibrary() public {
        ConfigureVaultLibraryHarness h = new ConfigureVaultLibraryHarness();
        h.checkAfter(_plan(address(honest)));

        ConfigureVault.Plan memory p = _plan(_relink(address(honest), "MerkleTreeLib", address(new RogueLibrary())));
        vm.expectRevert(bytes("vault: its MerkleTreeLib is not this repository's"));
        h.checkAfter(p);
    }

    /// @dev ConfigureVault's record for `p`, as it writes it, with `impl` behind the stub's proxy slot.
    function _record(ConfigureVault.Plan memory p) internal returns (string memory) {
        vm.store(address(p.vault), IMPLEMENTATION_SLOT, bytes32(uint256(uint160(p.implementation))));
        string memory o = "vault-config";
        vm.serializeAddress(o, "vault", address(p.vault));
        vm.serializeAddress(o, "implementation", p.implementation);
        vm.serializeAddress(o, "swapLib", p.swapLib);
        vm.serializeAddress(o, "registrationLib", p.registrationLib);
        vm.serializeAddress(o, "adminLib", p.adminLib);
        vm.serializeAddress(o, "merkleTreeLib", p.merkleTreeLib);
        vm.serializeAddress(o, "router", p.router);
        vm.serializeAddress(o, "token", p.token);
        vm.serializeUint(o, "tokenThreshold", 5_000_000 ether);
        vm.serializeUint(o, "tokenWindowCap", 25_000_000 ether);
        vm.serializeUint(o, "tokenMinShield", 1 ether);
        vm.serializeAddress(o, "tokenFeeRecipient", p.recipient);
        vm.serializeUint(o, "maxSwapIn", 14 ether);
        return vm.serializeUint(o, "maxGasFee", 0.007 ether);
    }

    /// @notice VerifyTerminal on the chain: the real libraries pass; a foreign one is refused even when the record names
    ///         it, and a record naming other libraries than the implementation's code is refused too.
    function test_verifyTerminalRefusesAForeignLibrary() public {
        IVerifyTerminalHarness h =
            IVerifyTerminalHarness(vm.deployCode("VerifyTerminalHarness.sol:VerifyTerminalLibraryHarness"));
        ConfigureVault.Plan memory p = _plan(address(honest));
        h.checkVault(_record(p), p.router);

        ConfigureVault.Plan memory rogue = _plan(_relink(address(honest), "MerkleTreeLib", address(new RogueLibrary())));
        string memory record = _record(rogue);
        vm.expectRevert(bytes("vault: its MerkleTreeLib is not this repository's"));
        h.checkVault(record, rogue.router);

        p.merkleTreeLib = makeAddr("another MerkleTreeLib");
        record = _record(p);
        vm.expectRevert(bytes("MerkleTreeLib: not the recorded one"));
        h.checkVault(record, p.router);
    }
}
