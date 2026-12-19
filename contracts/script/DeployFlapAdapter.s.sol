// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {IFlapPortal, IPancakeV2Factory, IWBNB} from "../src/interfaces/IFlap.sol";
import {FlapAdapter} from "../src/terminal/FlapAdapter.sol";
import {IVenueAdapter} from "../src/terminal/IVenueAdapter.sol";
import {TerminalRouter} from "../src/terminal/TerminalRouter.sol";

/// @notice Deploys FlapAdapter (docs/bnb/flap-adapter.md), its implementation and ERC-1967 proxy, and adds it to the
///         router DeployTerminal recorded: private trading of Flap's launches goes live with this script. Records
///         deployments/<chainid>.flap-adapter.json.
///
/// Environment:
///   ADAPTER_UPGRADER   upgrades the adapter (default: the sender)
///
/// Usage: forge clean && forge script script/DeployFlapAdapter.s.sol --rpc-url <rpc> --account <router admin> --broadcast --slow
///
/// The sender must hold the router's admin role: it adds the adapter. After the broadcast,
/// `verify()` reads the chain: the adapter, its roles, the router, and the implementation's code byte for byte.
contract DeployFlapAdapter is Script {
    // BNB Chain (56), as Deploy.s.sol pins them (read on 2026-12-15 and 2026-12-16, docs/bnb/flap.md).
    address internal constant FLAP_PORTAL = 0xe2cE6ab80874Fa9Fa2aAE65D277Dd6B8e65C9De0;
    address internal constant FLAP_TAX_TOKEN_V3 = 0x024f18294970B5c76c0691b87f138A0317156422;
    bytes32 internal constant FLAP_TAX_TOKEN_V3_CODEHASH =
        0xb530a7e0ff0d6ab435a5ec71f2b04092937735e23a0fb3a0746724ce9b875b4a;
    address internal constant PANCAKE_V2_FACTORY = 0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73;
    bytes32 internal constant PANCAKE_V2_FACTORY_CODEHASH =
        0x9e8d17faaee69b053be6ac65b2b2c317741d770cb5fbdd9512536d17e9e076ca;
    address internal constant WBNB = 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c;
    bytes32 internal constant WBNB_CODEHASH = 0xb7d84205eaaf83ce7b3940c6beaad6d22790255e34a9a2b486aa8cdfff118fe6;
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function run() external returns (FlapAdapter adapter) {
        require(block.chainid == 56, "FlapAdapter trades Flap's launches on BNB Chain (56)");
        _checkPins();
        TerminalRouter router = _router();
        require(router.hasRole(router.DEFAULT_ADMIN_ROLE(), msg.sender), "the sender is not the router's admin");
        address upgrader = vm.envOr("ADAPTER_UPGRADER", msg.sender);
        require(upgrader != address(0), "ADAPTER_UPGRADER is the zero address");

        vm.startBroadcast();
        FlapAdapter impl = _build();
        adapter = FlapAdapter(
            payable(address(new ERC1967Proxy(address(impl), abi.encodeCall(FlapAdapter.initialize, (upgrader)))))
        );
        router.addAdapter(adapter);
        vm.stopBroadcast();

        _check(adapter, address(impl), upgrader, router);
        _record(adapter, impl, upgrader, router);
    }

    /// @notice After the broadcast, against the chain: the record's adapter, its roles and the router's list, and the
    ///         implementation's code against this repository's, byte for byte (rebuilt in the simulation).
    function verify() external {
        string memory r = vm.readFile(_path());
        FlapAdapter adapter = FlapAdapter(payable(vm.parseJsonAddress(r, ".flapAdapter")));
        address impl = vm.parseJsonAddress(r, ".implementation");
        _checkPins();
        _check(adapter, impl, vm.parseJsonAddress(r, ".upgrader"), _router());
        FlapAdapter rebuilt = _build();
        // UUPS keeps the implementation's own address in its code (OpenZeppelin's `__self` immutable): the rebuilt copy
        // carries its own, so it is set to the deployed one before the codes are compared.
        bytes memory code = _replaceAddress(address(rebuilt).code, address(rebuilt), impl);
        require(keccak256(impl.code) == keccak256(code), "implementation code differs from this repository's");
        console2.log(
            "verified: roles, router, listing, and the implementation's code byte for byte (its own address aside)"
        );
    }

    function _build() internal returns (FlapAdapter) {
        return new FlapAdapter(
            IFlapPortal(FLAP_PORTAL), IPancakeV2Factory(PANCAKE_V2_FACTORY), IWBNB(WBNB), FLAP_TAX_TOKEN_V3
        );
    }

    /// @dev What the deployed adapter must be.
    function _check(FlapAdapter adapter, address impl, address upgrader, TerminalRouter router) internal view {
        require(address(uint160(uint256(vm.load(address(adapter), IMPLEMENTATION_SLOT)))) == impl, "implementation");
        require(address(adapter.portal()) == FLAP_PORTAL, "portal");
        require(address(adapter.factory()) == PANCAKE_V2_FACTORY, "factory");
        require(address(adapter.wbnb()) == WBNB, "wbnb");
        require(
            adapter.launchCodeHash()
                == keccak256(
                    abi.encodePacked(hex"363d3d373d3d3d363d73", FLAP_TAX_TOKEN_V3, hex"5af43d82803e903d91602b57fd5bf3")
                ),
            "launch code hash"
        );
        require(adapter.hasRole(adapter.UPGRADER_ROLE(), upgrader), "upgrader role");
        require(adapter.getRoleAdmin(adapter.UPGRADER_ROLE()) == adapter.UPGRADER_ROLE(), "the upgrader's admin");
        IVenueAdapter[] memory list = router.adapters();
        require(
            list.length == 1 && address(list[0]) == address(adapter), "the router's adapters are not this one alone"
        );
        address stealth = _stealth();
        require(address(router.adapterOf(stealth)) == address(adapter), "STEALTH does not trade through the adapter");
        (bool ok, uint256 threshold, uint256 windowCap) = router.listing(stealth);
        require(ok && threshold == adapter.LISTING_THRESHOLD() && windowCap == adapter.LISTING_WINDOW_CAP(), "listing");
        console2.log("flap adapter (proxy)", address(adapter));
        console2.log("implementation", impl);
        console2.log("upgrader", upgrader);
    }

    /// @dev Flap's implementation, PancakeSwap's factory and WBNB are the code the adapter was tested against.
    function _checkPins() internal view {
        require(
            FLAP_TAX_TOKEN_V3.codehash == FLAP_TAX_TOKEN_V3_CODEHASH, "Flap's Tax Token V3 implementation code changed"
        );
        require(PANCAKE_V2_FACTORY.codehash == PANCAKE_V2_FACTORY_CODEHASH, "PancakeSwap's V2 factory code changed");
        require(WBNB.codehash == WBNB_CODEHASH, "WBNB's code changed");
        require(FLAP_PORTAL.code.length != 0, "no Portal");
    }

    function _router() internal view returns (TerminalRouter) {
        string memory t = vm.readFile(string.concat("deployments/", vm.toString(block.chainid), ".terminal.json"));
        return TerminalRouter(payable(vm.parseJsonAddress(t, ".router")));
    }

    function _stealth() internal view returns (address) {
        string memory t = vm.readFile(string.concat("deployments/", vm.toString(block.chainid), ".terminal.json"));
        return vm.parseJsonAddress(t, ".token");
    }

    function _path() internal view returns (string memory) {
        return string.concat("deployments/", vm.toString(block.chainid), ".flap-adapter.json");
    }

    function _record(FlapAdapter adapter, FlapAdapter impl, address upgrader, TerminalRouter router) internal {
        string memory o = "flap";
        vm.serializeAddress(o, "flapAdapter", address(adapter));
        vm.serializeAddress(o, "implementation", address(impl));
        vm.serializeAddress(o, "upgrader", upgrader);
        vm.serializeAddress(o, "router", address(router));
        vm.serializeAddress(o, "portal", FLAP_PORTAL);
        vm.serializeAddress(o, "taxTokenImplementation", FLAP_TAX_TOKEN_V3);
        vm.serializeAddress(o, "factory", PANCAKE_V2_FACTORY);
        string memory json = vm.serializeAddress(o, "wbnb", WBNB);
        vm.writeJson(json, _path());
    }

    /// @dev `code` with every 20-byte occurrence of `from` written as `to`; refuses code that does not hold `from`.
    function _replaceAddress(bytes memory code, address from, address to) internal pure returns (bytes memory) {
        bytes20 f = bytes20(from);
        bytes20 t = bytes20(to);
        uint256 found;
        for (uint256 i; i + 20 <= code.length; i++) {
            bool same = true;
            for (uint256 k; k < 20; k++) {
                if (code[i + k] != f[k]) {
                    same = false;
                    break;
                }
            }
            if (!same) continue;
            for (uint256 k; k < 20; k++) {
                code[i + k] = t[k];
            }
            found++;
            i += 19;
        }
        require(found > 0, "the rebuilt code does not hold its own address");
        return code;
    }
}
