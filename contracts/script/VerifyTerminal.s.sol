// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Script.sol";

import {IVenueAdapter} from "../src/terminal/IVenueAdapter.sol";
import {TerminalRouter} from "../src/terminal/TerminalRouter.sol";
import {VaultLibraryCheck} from "./VaultLibraryCheck.sol";

/// @dev The vault's state this script reads. An interface rather than PrivateVault itself: importing the vault would put
///      this script in the vault's 200-run compilation unit (see VerifyTerminalProfile.t.sol).
interface IVaultState {
    function tokenConfig(address token)
        external
        view
        returns (bool listed, bool entriesPaused, uint256 threshold, uint256 windowCap, uint256 minShield);
    function tokenFeeRecipient() external view returns (address);
    function swapState() external view returns (address, bool, uint256, uint256, uint256);
}

/// @notice Reads the chain after DeployTerminal and ConfigureVault and compares it with their records. Those scripts check
///         what forge simulated; this one checks what the chain holds. It sends nothing and needs no key.
///
///         The router: its implementation, vault and roles, and its adapters: none while private trading is off
///         (docs/bnb/migration-plan.md, D6 in section 6), FlapAdapter alone once DeployFlapAdapter has run. The vault's implementation must be linked to the libraries ConfigureVault
///         recorded, each the code this repository builds for the vault, byte for byte (VaultLibraryCheck).
///
/// Usage: forge script script/VerifyTerminal.s.sol --rpc-url <rpc>
contract VerifyTerminal is VaultLibraryCheck {
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    /// @dev BNB Chain's contract size limit, as Ethereum's (EIP-170).
    uint256 internal constant CODE_LIMIT = 24_576;

    function run() external view {
        string memory prefix = string.concat("deployments/", vm.toString(block.chainid));
        string memory terminal = vm.readFile(string.concat(prefix, ".terminal.json"));
        string memory config = vm.readFile(string.concat(prefix, ".vault-config.json"));
        address stealth = vm.parseJsonAddress(config, ".token");
        require(vm.parseJsonAddress(terminal, ".token") == stealth, "the two records name different tokens");
        _checkRouter(terminal);
        _checkAdapters(prefix, terminal, stealth);
        _checkVault(config, vm.parseJsonAddress(terminal, ".router"));
        console2.log("the chain matches the records");
    }

    /// @dev Before DeployFlapAdapter, private trading is off: the router holds no adapter and trades nothing, STEALTH
    ///      included. After it, the router holds that adapter alone, at the recorded implementation, and STEALTH trades
    ///      through it (docs/bnb/flap-adapter.md).
    function _checkAdapters(string memory prefix, string memory r, address stealth) internal view {
        TerminalRouter router = TerminalRouter(payable(vm.parseJsonAddress(r, ".router")));
        string memory flapPath = string.concat(prefix, ".flap-adapter.json");
        if (!vm.exists(flapPath)) {
            require(router.adapters().length == 0, "the router holds adapters");
            require(address(router.adapterOf(stealth)) == address(0), "STEALTH has an adapter");
            console2.log("adapters: none");
            return;
        }
        string memory f = vm.readFile(flapPath);
        address flap = vm.parseJsonAddress(f, ".flapAdapter");
        require(vm.parseJsonAddress(f, ".router") == address(router), "the Flap adapter's record names another router");
        IVenueAdapter[] memory list = router.adapters();
        require(list.length == 1 && address(list[0]) == flap, "the router's adapters are not the Flap adapter alone");
        require(_implementation(flap) == vm.parseJsonAddress(f, ".implementation"), "Flap adapter implementation");
        require(address(router.adapterOf(stealth)) == flap, "STEALTH does not trade through the Flap adapter");
        console2.log("adapters: FlapAdapter", flap);
    }

    function _checkRouter(string memory r) internal view {
        TerminalRouter router = TerminalRouter(payable(vm.parseJsonAddress(r, ".router")));
        require(
            _implementation(address(router)) == vm.parseJsonAddress(r, ".routerImplementation"), "router implementation"
        );
        require(router.vault() == vm.parseJsonAddress(r, ".vault"), "router: vault");
        require(router.hasRole(router.DEFAULT_ADMIN_ROLE(), vm.parseJsonAddress(r, ".routerAdmin")), "router: admin");
        require(router.hasRole(router.UPGRADER_ROLE(), vm.parseJsonAddress(r, ".routerUpgrader")), "router: upgrader");
        console2.log("router", address(router));
    }

    function _checkVault(string memory r, address router) internal view {
        IVaultState vault = IVaultState(vm.parseJsonAddress(r, ".vault"));
        address implementation = vm.parseJsonAddress(r, ".implementation");
        require(_implementation(address(vault)) == implementation, "vault implementation");
        require(implementation.code.length != 0, "the implementation has no code");
        require(implementation.code.length <= CODE_LIMIT, "the implementation is above the code limit");
        // The libraries the implementation's code is linked to: the recorded ones, each this repository's build.
        VaultLibraries memory libs = _checkVaultLibraries(implementation);
        require(vm.parseJsonAddress(r, ".swapLib") == libs.swapLib, "SwapLib: not the recorded one");
        require(
            vm.parseJsonAddress(r, ".registrationLib") == libs.registrationLib, "RegistrationLib: not the recorded one"
        );
        require(vm.parseJsonAddress(r, ".adminLib") == libs.adminLib, "AdminLib: not the recorded one");
        require(vm.parseJsonAddress(r, ".merkleTreeLib") == libs.merkleTreeLib, "MerkleTreeLib: not the recorded one");
        require(vm.parseJsonAddress(r, ".router") == router, "the two records name different routers");
        (bool listed,, uint256 threshold, uint256 windowCap, uint256 minShield) =
            vault.tokenConfig(vm.parseJsonAddress(r, ".token"));
        require(listed, "vault: the STEALTH token is not listed");
        require(threshold == vm.parseJsonUint(r, ".tokenThreshold"), "vault: the token's threshold");
        require(windowCap == vm.parseJsonUint(r, ".tokenWindowCap"), "vault: the token's window cap");
        require(
            minShield == vm.parseJsonUint(r, ".tokenMinShield") && minShield != 0, "vault: the token's minimum shield"
        );
        require(vault.tokenFeeRecipient() == vm.parseJsonAddress(r, ".tokenFeeRecipient"), "vault: token fee recipient");
        (address named,, uint256 maxIn,, uint256 maxGas) = vault.swapState();
        require(named == router, "vault: router");
        require(maxIn == vm.parseJsonUint(r, ".maxSwapIn"), "vault: maxSwapIn");
        require(maxGas == vm.parseJsonUint(r, ".maxGasFee") && maxGas != 0, "vault: maxGasFee");
        console2.log("vault", address(vault));
    }

    function _implementation(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT))));
    }
}
