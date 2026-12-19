// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";

import {PerpsBox} from "../src/perps/PerpsBox.sol";
import {PerpsBridge, IPerpsVault} from "../src/perps/PerpsBridge.sol";

/// @dev The vault as the script reads it. An interface rather than PrivateVault itself: importing the vault would put
///      this script, and the bridge it deploys, in the vault's 200-run compilation unit.
interface IAsterDeployVaultView {
    function hasRole(bytes32 role, address account) external view returns (bool);
    function UPGRADER_ROLE() external view returns (bytes32);
    function GUARDIAN_ROLE() external view returns (bytes32);
    function MAX_AMOUNT() external view returns (uint256);
    function entriesPaused() external view returns (bool);
}

/// @notice Deploys PerpsBridge, unchanged, behind an ERC-1967 proxy on BNB Chain with Aster's perps vault as its only
///         target (docs/bnb/aster-perps.md, decision D1 and plan 7.1): an Out box's `send` calls
///         `depositFor(NATIVE, perpsAddress, amount, 1)` on Aster's vault with the amount as its value. The bridge's
///         three roles (admin, upgrader, guardian) go to ADMIN, which must hold the same three roles on stealth's
///         vault: on BNB Chain, the deployer. The roles and the target are set by `initialize`, in the proxy's own
///         deployment. It changes nothing in the vault: the vault pays a box as any exit, and the bridge shields as
///         anyone can.
///
/// Before it: Deploy (whose record names the vault).
///
/// Environment:
///   ADMIN    the bridge's admin, upgrader and guardian (default: the sender); must be the vault's admin, upgrader
///            and guardian
///   VAULT    the vault proxy (default: deployments/<chainid>.vault.json, which Deploy writes)
///
/// Usage, from the deployer:
///   forge clean && forge script script/DeployPerpsAster.s.sol --rpc-url <rpc> --account <deployer> --broadcast --slow
/// `run` checks forge's simulation and writes `deployments/<chainid>.perps.pending.json` only. Then, with no key:
///   forge script script/DeployPerpsAster.s.sol --sig 'verify()' --rpc-url <rpc>
/// reads the bridge back from the chain: the proxy's implementation, the roles, the target, Aster's vault as tested,
/// and the implementation's and the proxy's code against this build, byte for byte. Only then it writes
/// `deployments/<chainid>.perps.json`, which the SDK, the service and the app read, and removes the pending record.
/// Run again later, it checks the deployed bridge against that record.
///
/// Records are written for BNB Chain (56) and for a local fork started with `--chain-id 31337` (gitignored), never
/// for another chain.
contract DeployPerpsAster is Script {
    using stdJson for string;

    uint256 internal constant BSC = 56;
    uint256 internal constant LOCAL = 31337;

    /// @dev Aster's perps vault on BNB Chain (docs/bnb/aster-perps.md, X1): an ERC-1967 UUPS proxy to AstherusVault,
    ///      upgraded only through Aster's timelock (X2). The code below is the code the bridge was tested against
    ///      (test/PerpsBridgeAsterFork.t.sol), read on 2026-12-17: an upgrade of Aster's vault stops this script and
    ///      `verify()` until it is read again.
    address internal constant ASTER_VAULT = 0x128463A60784c4D3f46c23Af3f65Ed859Ba87974;
    bytes32 internal constant ASTER_VAULT_CODEHASH = 0x0959a24babb02d4d6c6ef27aaec9c34e824a2c55d24b13a8b3dae8401138e1c4;
    address internal constant ASTER_VAULT_IMPLEMENTATION = 0x9a183b1E8939d7a7bd49C47ab0AD540f8aa07360;
    bytes32 internal constant ASTER_VAULT_IMPLEMENTATION_CODEHASH =
        0xe40c60aae9eca24f9f9a0f54f0ff2366f44b80909f4aa61804b2e399d999a20b;
    /// @dev Aster's currency for native BNB, `address(bytes20(keccak256("NATIVE")))` (X3).
    address internal constant ASTER_NATIVE = 0xfdAE1bA7C826aBDc4c99903c8056f82a1A04a615;
    /// @dev The broker an Out box's deposit names: 1 lands on the futures account (live trial T1).
    uint256 internal constant ASTER_BROKER = 1;
    /// @dev Relay's contracts on BNB Chain, the Hyperliquid bridge's targets (DeployPerps.s.sol): not targets here.
    address internal constant RELAY_DEPOSITORY = 0x4cD00E387622C35bDDB9b4c962C136462338BC31;
    address internal constant RELAY_ROUTER = 0x0729E2a4716d9f7dD17858d5d504426D228697f7;
    /// @dev OpenZeppelin's Initializable namespace: the version a disabled implementation holds is type(uint64).max.
    bytes32 internal constant INITIALIZABLE_STORAGE =
        0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    struct Plan {
        PerpsBridge implementation;
        PerpsBridge bridge;
        address deployer;
    }

    /// @dev The vault, and the bridge's three roles' holder. Set from the environment by `run`, from the record by
    ///      `verify`.
    address internal vault;
    address internal admin;

    // ------------------------------------------------------------------
    // Entry points
    // ------------------------------------------------------------------

    function run() external returns (Plan memory p) {
        _checkBuild();
        (, p.deployer,) = vm.readCallers();
        vault = _vaultSetting();
        admin = _adminSetting(p.deployer);
        _checkBefore();

        vm.startBroadcast();
        _deploy(p);
        vm.stopBroadcast();

        _checkAfter(p);
        // A dry run deployed nothing: its addresses are not even pending.
        if (vm.isContext(VmSafe.ForgeContext.ScriptDryRun)) {
            console2.log("dry run: no record written");
        } else {
            _record(p, ".perps.pending.json");
        }
        console2.log("perps bridge (proxy)", address(p.bridge));
        console2.log("perps bridge implementation", address(p.implementation));
        console2.log("target: Aster's vault", ASTER_VAULT);
    }

    /// @notice Reads the bridge of the pending record (or, once there is none, of the deployment's record) back from
    ///         the chain, checks everything `run` checked and that its code is this build's, and only then writes the
    ///         deployment's record. Sends nothing. A broadcast that stopped part way, or a run never sent, fails here.
    function verify() external returns (Plan memory p) {
        _checkBuild();
        string memory pendingPath = _path(".perps.pending.json");
        bool pending = vm.exists(pendingPath);
        string memory r = vm.readFile(pending ? pendingPath : _path(".perps.json"));
        require(r.readUint(".chainId") == block.chainid, "verify: a record of another chain");
        require(r.readAddress(".asterVault") == ASTER_VAULT, "verify: the record names another target");
        p.bridge = PerpsBridge(payable(r.readAddress(".bridge")));
        p.implementation = PerpsBridge(payable(r.readAddress(".implementation")));
        p.deployer = r.readAddress(".deployer");
        vault = r.readAddress(".vault");
        admin = r.readAddress(".admin");
        require(address(p.bridge).code.length != 0, "verify: no bridge on this chain");
        require(address(p.implementation).code.length != 0, "verify: no implementation on this chain");
        _checkBefore();
        _checkAfter(p);
        _checkCode(p);
        _record(p, ".perps.json");
        if (pending) vm.removeFile(pendingPath);
        console2.log("verified on chain", block.chainid, "perps bridge", address(p.bridge));
        console2.log("roles, Aster's vault as the only target, and the code byte for byte (its own address aside)");
    }

    // ------------------------------------------------------------------
    // Steps
    // ------------------------------------------------------------------

    /// @dev Built with the solc foundry.toml pins, 0.8.39.
    function _checkBuild() internal view {
        require(
            vm.contains(
                vm.parseJsonString(vm.readFile("out/PerpsBridge.sol/PerpsBridge.json"), ".metadata.compiler.version"),
                "0.8.39+"
            ),
            "deploy: PerpsBridge is not the solc 0.8.39 build"
        );
    }

    /// @dev The vault, the roles' holder and Aster's vault are what the bridge is made for.
    function _checkBefore() internal view {
        IAsterDeployVaultView v = IAsterDeployVaultView(vault);
        require(vault.code.length != 0, "before: no vault here");
        require(admin != address(0), "before: no ADMIN");
        require(v.hasRole(bytes32(0), admin), "before: ADMIN is not the vault's admin");
        require(v.hasRole(v.UPGRADER_ROLE(), admin), "before: ADMIN is not the vault's upgrader");
        require(v.hasRole(v.GUARDIAN_ROLE(), admin), "before: ADMIN is not the vault's guardian");
        // The owner's sweep of a listed asset reads it: a vault without it would refuse every such sweep.
        v.entriesPaused();
        _checkAster();
    }

    /// @dev Aster's vault is the code the bridge was tested against, and takes native BNB.
    function _checkAster() internal view {
        require(ASTER_VAULT.codehash == ASTER_VAULT_CODEHASH, "aster: the vault's proxy code changed");
        require(
            _implementationOf(ASTER_VAULT) == ASTER_VAULT_IMPLEMENTATION,
            "aster: the vault was upgraded since it was read"
        );
        require(
            ASTER_VAULT_IMPLEMENTATION.codehash == ASTER_VAULT_IMPLEMENTATION_CODEHASH,
            "aster: the vault's implementation code changed"
        );
        require(_asterTakesNative(), "aster: the vault does not take native BNB");
    }

    function _deploy(Plan memory p) internal {
        p.implementation = new PerpsBridge(IPerpsVault(vault));
        p.bridge = PerpsBridge(payable(address(new ERC1967Proxy(address(p.implementation), _init()))));
    }

    /// @dev What a fresh deployment holds, read from the chain. Its balance is not checked: anyone can force BNB onto
    ///      any address, and the bridge counts only what its boxes hand it.
    function _checkAfter(Plan memory p) internal view {
        PerpsBridge b = p.bridge;
        require(_implementationOf(address(b)) == address(p.implementation), "after: the proxy points elsewhere");
        require(
            uint256(vm.load(address(p.implementation), INITIALIZABLE_STORAGE)) == type(uint64).max,
            "after: the implementation can be initialized"
        );
        require(address(b.vault()) == vault && address(p.implementation.vault()) == vault, "after: the vault");
        bytes32 boxCode = keccak256(type(PerpsBox).creationCode);
        require(b.boxCodeHash() == boxCode && p.implementation.boxCodeHash() == boxCode, "after: the box code");
        require(b.MAX_AMOUNT() == IAsterDeployVaultView(vault).MAX_AMOUNT(), "after: the vault's note limit");

        // Each role has one holder; only an upgrader names upgraders.
        _checkRole(b, b.DEFAULT_ADMIN_ROLE(), "after: admin");
        _checkRole(b, b.UPGRADER_ROLE(), "after: upgrader");
        _checkRole(b, b.GUARDIAN_ROLE(), "after: guardian");
        require(b.getRoleAdmin(b.UPGRADER_ROLE()) == b.UPGRADER_ROLE(), "after: the upgrader's admin");
        require(b.getRoleAdmin(b.GUARDIAN_ROLE()) == b.DEFAULT_ADMIN_ROLE(), "after: the guardian's admin");
        require(b.getRoleAdmin(b.DEFAULT_ADMIN_ROLE()) == b.DEFAULT_ADMIN_ROLE(), "after: the admin's admin");
        require(p.implementation.getRoleMemberCount(b.DEFAULT_ADMIN_ROLE()) == 0, "after: the implementation has roles");

        require(b.targets(ASTER_VAULT), "after: Aster's vault is not a target");
        require(
            !b.targets(RELAY_DEPOSITORY) && !b.targets(RELAY_ROUTER) && !b.targets(vault) && !b.targets(address(b)),
            "after: an unexpected target"
        );
        require(!b.paused(), "after: paused");

        // A box address, as the app asks for one, is where the bridge's CREATE2 puts it, for Aster's call.
        PerpsBridge.Out memory o = PerpsBridge.Out({
            asset: address(0),
            amount: 0.05 ether,
            fee: 0.0002 ether,
            target: ASTER_VAULT,
            callHash: keccak256(depositCall(address(1), 0.05 ether)),
            deadline: uint64(block.timestamp + 20 minutes),
            refundStub: 1,
            refundCiphertextHash: keccak256("ciphertext"),
            ownerHash: keccak256(abi.encode(address(1), bytes32(0)))
        });
        require(b.outAddress(o) == Create2.computeAddress(b.outSalt(o), boxCode, address(b)), "after: a box's address");
    }

    function _checkRole(PerpsBridge b, bytes32 role, string memory what) internal view {
        require(b.getRoleMemberCount(role) == 1 && b.getRoleMember(role, 0) == admin, what);
    }

    /// @dev The implementation and the proxy on chain are this build's: the same code as one deployed here in the
    ///      script's own simulation, which sends nothing. UUPSUpgradeable keeps the implementation's own address as an
    ///      immutable, so the fresh code is compared with that address replaced by the deployed one's.
    function _checkCode(Plan memory p) internal {
        PerpsBridge fresh = new PerpsBridge(IPerpsVault(vault));
        (bytes memory expected, uint256 replaced) =
            _replaceAddress(address(fresh).code, address(fresh), address(p.implementation));
        require(replaced != 0, "verify: no own address in the implementation's code");
        require(keccak256(expected) == address(p.implementation).codehash, "verify: the implementation's code");
        address proxy = address(new ERC1967Proxy(address(fresh), _init()));
        require(address(p.bridge).codehash == proxy.codehash, "verify: the proxy's code");
    }

    /// @notice The one call an Out box makes: `depositFor(NATIVE, perps, amount, 1)` on Aster's vault, whose value
    ///         must be `amount` (X3). The box commits to its keccak256 (`callHash`).
    function depositCall(address perps, uint256 amount) public pure returns (bytes memory) {
        return abi.encodeWithSignature(
            "depositFor(address,address,uint256,uint256)", ASTER_NATIVE, perps, amount, ASTER_BROKER
        );
    }

    /// @dev `code` with every 20-byte occurrence of `from` overwritten with `to`, and how many there were.
    function _replaceAddress(bytes memory code, address from, address to)
        internal
        pure
        returns (bytes memory, uint256 replaced)
    {
        bytes20 f = bytes20(from);
        bytes20 t = bytes20(to);
        for (uint256 i; i + 20 <= code.length; ++i) {
            bytes20 word;
            assembly ("memory-safe") {
                word := mload(add(add(code, 32), i))
            }
            if (word != f) continue;
            for (uint256 j; j < 20; ++j) {
                code[i + j] = t[j];
            }
            ++replaced;
            i += 19;
        }
        return (code, replaced);
    }

    function _record(Plan memory p, string memory suffix) internal {
        string memory o = "perps-aster";
        // The chain the record was read from, so a reader can refuse a record of another chain by itself.
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "bridge", address(p.bridge));
        vm.serializeAddress(o, "implementation", address(p.implementation));
        vm.serializeBytes32(o, "implementationCodehash", address(p.implementation).codehash);
        vm.serializeBytes32(o, "boxCodeHash", p.bridge.boxCodeHash());
        vm.serializeAddress(o, "admin", admin);
        vm.serializeAddress(o, "upgrader", admin);
        vm.serializeAddress(o, "guardian", admin);
        vm.serializeAddress(o, "deployer", p.deployer);
        vm.serializeAddress(o, "vault", vault);
        vm.serializeAddress(o, "asterVault", ASTER_VAULT);
        vm.serializeAddress(o, "asterVaultImplementation", ASTER_VAULT_IMPLEMENTATION);
        vm.serializeAddress(o, "asterNative", ASTER_NATIVE);
        vm.serializeUint(o, "asterBroker", ASTER_BROKER);
        vm.serializeUint(o, "lateGrace", p.bridge.LATE_GRACE());
        vm.serializeUint(o, "abandonAfter", p.bridge.ABANDON_AFTER());
        // No block here: a script's block.number is the one it simulated at, not the one the deploy landed in.
        string memory json = vm.serializeString(o, "solc", "0.8.39");
        vm.writeJson(json, _path(suffix));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /// @dev The record's path on this chain: BNB Chain's, or a local fork's. Any other chain gets none.
    function _path(string memory suffix) internal view virtual returns (string memory) {
        require(block.chainid == BSC || block.chainid == LOCAL, "deploy: no record for this chain");
        return string.concat("deployments/", vm.toString(block.chainid), suffix);
    }

    function _init() internal view returns (bytes memory) {
        address[] memory targets = new address[](1);
        targets[0] = ASTER_VAULT;
        return abi.encodeCall(PerpsBridge.initialize, (admin, admin, admin, targets));
    }

    /// @dev ADMIN, else the sender.
    function _adminSetting(address deployer) internal view virtual returns (address) {
        return vm.envOr("ADMIN", deployer);
    }

    /// @dev VAULT, else the vault Deploy recorded.
    function _vaultSetting() internal view virtual returns (address) {
        address v = vm.envOr("VAULT", address(0));
        if (v != address(0)) return v;
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".vault.json");
        require(vm.exists(path), "set VAULT (or run Deploy first)");
        return vm.parseJsonAddress(vm.readFile(path), ".vault");
    }

    function _implementationOf(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    /// @dev Aster lists a currency by storing it as the first field of `supportToken(currency)`; `removeToken` clears
    ///      it, and `depositFor` of that currency then reverts.
    function _asterTakesNative() internal view returns (bool) {
        (bool ok, bytes memory ret) =
            ASTER_VAULT.staticcall(abi.encodeWithSignature("supportToken(address)", ASTER_NATIVE));
        return ok && ret.length >= 32 && abi.decode(ret, (address)) == ASTER_NATIVE;
    }
}
