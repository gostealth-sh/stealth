// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {TerminalRouter} from "../src/terminal/TerminalRouter.sol";

/// @notice Deploys the router the vault swaps through, its implementation and proxy, with no adapter: private trading is
///         off at launch (docs/bnb/migration-plan.md, D6 in section 6), and an adapter added later needs no change to the vault. It
///         touches nothing in the vault: ConfigureVault names the router in the vault. See docs/bnb/trading-terminal.md.
///
/// Usage: forge clean && forge script script/DeployTerminal.s.sol --rpc-url <rpc> --account <key> --broadcast --slow
///
/// The checks below read forge's simulation. After the broadcast, VerifyTerminal reads the chain.
///
/// Environment:
///   VAULT                    the vault proxy (default: deployments/<chainid>.vault.json, which Deploy writes)
///   TOKEN                    the STEALTH token (default: deployments/<chainid>.json, which Deploy writes)
///   ROUTER_ADMIN             adds and removes adapters (default: the sender)
///   ROUTER_UPGRADER          may replace the router. Required on BNB Chain: with it, a key can make every swap pay
///                            only its minimum, so it is a decision and not a default. Elsewhere: the sender.
contract DeployTerminal is Script {
    uint256 internal constant BSC = 56;

    struct Plan {
        address vault;
        address token;
        address admin;
        address upgrader;
        address sender;
        address implementation;
        TerminalRouter router;
    }

    function run() external returns (Plan memory p) {
        p.sender = msg.sender;
        p.vault = vm.envOr("VAULT", _recorded(".vault.json", ".vault"));
        p.token = vm.envOr("TOKEN", _recorded(".json", ".token"));
        p.admin = vm.envOr("ROUTER_ADMIN", p.sender);
        require(p.admin != address(0), "ROUTER_ADMIN is the zero address: adapters could never change");
        p.upgrader = vm.envOr("ROUTER_UPGRADER", address(0));
        if (p.upgrader == address(0)) {
            require(block.chainid != BSC, "ROUTER_UPGRADER must be chosen on BNB Chain: it is not a default");
            p.upgrader = p.sender;
        }
        require(p.vault.code.length != 0, "no vault at VAULT");
        require(p.token.code.length != 0, "no STEALTH token at TOKEN");

        vm.startBroadcast();
        p.implementation = address(new TerminalRouter());
        bytes memory init = abi.encodeCall(TerminalRouter.initialize, (p.vault, p.sender, p.upgrader));
        p.router = TerminalRouter(payable(address(new ERC1967Proxy(p.implementation, init))));
        if (p.admin != p.sender) {
            bytes32 adminRole = p.router.DEFAULT_ADMIN_ROLE();
            p.router.grantRole(adminRole, p.admin);
            p.router.renounceRole(adminRole, p.sender);
        }
        vm.stopBroadcast();

        _checkAfter(p);
        _record(p);

        console2.log("router implementation", p.implementation);
        console2.log("router", address(p.router));
        console2.log("router admin", p.admin);
        console2.log("router upgrader", p.upgrader);
    }

    function _checkAfter(Plan memory p) internal view {
        TerminalRouter r = p.router;
        require(r.vault() == p.vault, "after: vault");
        require(r.hasRole(r.DEFAULT_ADMIN_ROLE(), p.admin), "after: router admin");
        require(r.hasRole(r.UPGRADER_ROLE(), p.upgrader), "after: router upgrader");
        require(r.getRoleAdmin(r.UPGRADER_ROLE()) == r.UPGRADER_ROLE(), "after: the upgrader's admin");
        if (p.admin != p.sender) {
            require(!r.hasRole(r.DEFAULT_ADMIN_ROLE(), p.sender), "after: the sender kept the admin role");
        }
        // Private trading is off: the router holds no adapter.
        require(r.adapters().length == 0, "after: no adapters");
        require(address(r.adapterOf(p.token)) == address(0), "after: STEALTH has an adapter");
    }

    function _record(Plan memory p) internal {
        string memory o = "terminal";
        vm.serializeAddress(o, "vault", p.vault);
        vm.serializeAddress(o, "token", p.token);
        vm.serializeAddress(o, "routerImplementation", p.implementation);
        vm.serializeAddress(o, "router", address(p.router));
        vm.serializeAddress(o, "routerAdmin", p.admin);
        string memory json = vm.serializeAddress(o, "routerUpgrader", p.upgrader);
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".terminal.json"));
    }

    /// @dev An address from one of our deploy's records, or zero when the record or the key is missing (the env
    ///      variable must then be set).
    function _recorded(string memory suffix, string memory key) internal view returns (address) {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), suffix);
        if (!vm.exists(path)) return address(0);
        string memory json = vm.readFile(path);
        return vm.keyExistsJson(json, key) ? vm.parseJsonAddress(json, key) : address(0);
    }
}
