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
interface IVaultView {
    function hasRole(bytes32 role, address account) external view returns (bool);
    function UPGRADER_ROLE() external view returns (bytes32);
    function GUARDIAN_ROLE() external view returns (bytes32);
    function MAX_AMOUNT() external view returns (uint256);
    function entriesPaused() external view returns (bool);
}

/// @notice Deploys PerpsBridge behind an ERC-1967 proxy whose three roles (admin, upgrader, guardian) are the vault's
///         admin key, whose Out boxes send native BNB, and whose only target is Relay's depository on BNB Chain (a
///         native BNB route deposits there; Relay's router, which a token route calls, is not listed; see
///         docs/bnb/migration-plan.md, C12 and D3). The roles and the target are set by
///         `initialize`, in the proxy's own deployment: the deployer needs no role and keeps none, and may be that same
///         key. It changes nothing in the vault: the vault pays a box as any exit, and the bridge shields as anyone
///         can. See docs/bnb/perps-service.md.
///
/// Before it: Deploy (whose record names the vault). The vault holds no USDC: perps are funded in BNB.
///
/// Environment:
///   ADMIN    the vault's admin, upgrader and guardian, which become the bridge's three roles; required
///   VAULT    the vault proxy (default: deployments/<chainid>.vault.json, which Deploy writes)
///
/// Usage, from any funded key:
///   forge clean && forge script script/DeployPerps.s.sol \
///     --rpc-url <rpc> --account <deployer> --broadcast --slow
/// The checks of `run` read forge's simulation, so it writes `deployments/<chainid>.perps.pending.json` only. Then, with
/// no key:
///   forge script script/DeployPerps.s.sol --sig 'confirm()' --rpc-url <rpc>
/// reads everything back from the chain, checks it all again and that the code there is this build, and only then
/// writes `deployments/<chainid>.perps.json`, which the SDK, the service and the app read.
///
/// Records are written for BNB Chain (56) and for a local fork started with `--chain-id 31337` (gitignored), never
/// for another chain: a record named 56 always comes from chain 56.
contract DeployPerps is Script {
    using stdJson for string;

    uint256 internal constant BSC = 56;
    uint256 internal constant LOCAL = 31337;

    /// @dev Relay's contracts on BNB Chain, as `api.relay.link/chains` and its quotes of 2026-12-15 name them: the
    ///      depository a native BNB route deposits into, the bridge's one target, and the router a token route calls
    ///      (it swaps, then deposits), which the bridge must not call.
    address internal constant RELAY_ROUTER = 0x0729E2a4716d9f7dD17858d5d504426D228697f7;
    address internal constant RELAY_DEPOSITORY = 0x4cD00E387622C35bDDB9b4c962C136462338BC31;
    /// @dev OpenZeppelin's Initializable namespace: the version a disabled implementation holds is type(uint64).max.
    bytes32 internal constant INITIALIZABLE_STORAGE =
        0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    struct Plan {
        PerpsBridge implementation;
        PerpsBridge bridge;
        address deployer;
    }

    /// @dev The vault, and its admin, upgrader and guardian (as the router's): the bridge's three
    ///      roles. Set from the environment by `run`, from the pending record by `confirm`.
    address internal vault;
    address internal admin;

    // ------------------------------------------------------------------
    // Entry points
    // ------------------------------------------------------------------

    function run() external returns (Plan memory p) {
        _checkBuild();
        (, p.deployer,) = vm.readCallers();
        vault = _vaultFromEnv();
        admin = vm.envAddress("ADMIN");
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
    }

    /// @notice Reads the pending record's bridge back from the chain, checks everything `run` checked and that its code
    ///         is this build, and only then writes the deployment's record. Sends nothing. A broadcast that stopped part
    ///         way, or a run never sent, fails here and writes nothing.
    function confirm() external returns (Plan memory p) {
        _checkBuild();
        string memory pending = vm.readFile(_path(".perps.pending.json"));
        require(pending.readUint(".chainId") == block.chainid, "confirm: a record of another chain");
        p.bridge = PerpsBridge(payable(pending.readAddress(".bridge")));
        p.implementation = PerpsBridge(payable(pending.readAddress(".implementation")));
        p.deployer = pending.readAddress(".deployer");
        vault = pending.readAddress(".vault");
        admin = pending.readAddress(".admin");
        require(address(p.bridge).code.length != 0, "confirm: no bridge on this chain");
        require(address(p.implementation).code.length != 0, "confirm: no implementation on this chain");
        _checkBefore();
        _checkAfter(p);
        _checkCode(p);
        _record(p, ".perps.json");
        console2.log("confirmed on chain", block.chainid, "perps bridge", address(p.bridge));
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

    /// @dev The vault, its admin and Relay's depository are what the bridge is made for.
    function _checkBefore() internal view {
        IVaultView v = IVaultView(vault);
        require(vault.code.length != 0, "before: no vault here");
        require(v.hasRole(bytes32(0), admin), "before: ADMIN is not the vault's admin");
        require(v.hasRole(v.UPGRADER_ROLE(), admin), "before: ADMIN is not the vault's upgrader");
        require(v.hasRole(v.GUARDIAN_ROLE(), admin), "before: ADMIN is not the vault's guardian");
        // The owner's sweep of a listed asset reads it: a vault without it would refuse every such sweep.
        v.entriesPaused();
        require(RELAY_DEPOSITORY.code.length != 0, "before: no Relay depository here");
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
        require(b.MAX_AMOUNT() == IVaultView(vault).MAX_AMOUNT(), "after: the vault's note limit");

        // Each role has one holder, the vault's admin; only an upgrader names upgraders.
        _checkRole(b, b.DEFAULT_ADMIN_ROLE(), "after: admin");
        _checkRole(b, b.UPGRADER_ROLE(), "after: upgrader");
        _checkRole(b, b.GUARDIAN_ROLE(), "after: guardian");
        require(b.getRoleAdmin(b.UPGRADER_ROLE()) == b.UPGRADER_ROLE(), "after: the upgrader's admin");
        require(b.getRoleAdmin(b.GUARDIAN_ROLE()) == b.DEFAULT_ADMIN_ROLE(), "after: the guardian's admin");
        require(b.getRoleAdmin(b.DEFAULT_ADMIN_ROLE()) == b.DEFAULT_ADMIN_ROLE(), "after: the admin's admin");
        require(p.implementation.getRoleMemberCount(b.DEFAULT_ADMIN_ROLE()) == 0, "after: the implementation has roles");

        require(b.targets(RELAY_DEPOSITORY), "after: Relay's depository");
        require(!b.targets(RELAY_ROUTER) && !b.targets(vault) && !b.targets(address(b)), "after: an unexpected target");
        require(!b.paused(), "after: paused");

        // A box address, as the app asks for one, is where the bridge's CREATE2 puts it.
        PerpsBridge.Out memory o = PerpsBridge.Out({
            asset: address(0),
            amount: 0.05 ether,
            fee: 0.0002 ether,
            target: RELAY_DEPOSITORY,
            callHash: keccak256("call"),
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
        require(replaced != 0, "confirm: no own address in the implementation's code");
        require(keccak256(expected) == address(p.implementation).codehash, "confirm: the implementation's code");
        address proxy = address(new ERC1967Proxy(address(fresh), _init()));
        require(address(p.bridge).codehash == proxy.codehash, "confirm: the proxy's code");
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
        string memory o = "perps";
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
        vm.serializeAddress(o, "relayDepository", RELAY_DEPOSITORY);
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
    function _path(string memory suffix) internal view returns (string memory) {
        require(block.chainid == BSC || block.chainid == LOCAL, "deploy: no record for this chain");
        return string.concat("deployments/", vm.toString(block.chainid), suffix);
    }

    function _init() internal view returns (bytes memory) {
        address[] memory targets = new address[](1);
        targets[0] = RELAY_DEPOSITORY;
        return abi.encodeCall(PerpsBridge.initialize, (admin, admin, admin, targets));
    }

    /// @dev VAULT, else the vault Deploy recorded.
    function _vaultFromEnv() internal view returns (address) {
        address v = vm.envOr("VAULT", address(0));
        if (v != address(0)) return v;
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".vault.json");
        require(vm.exists(path), "set VAULT (or run Deploy first)");
        return vm.parseJsonAddress(vm.readFile(path), ".vault");
    }

    function _implementationOf(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }
}
