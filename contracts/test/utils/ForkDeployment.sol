// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {FeeCollector} from "../../src/FeeCollector.sol";
import {StealthBurner} from "../../src/burner/StealthBurner.sol";
import {PrivateVault} from "../../src/PrivateVault.sol";
import {IPancakeV2Factory, IWBNB} from "../../src/interfaces/IFlap.sol";
import {TerminalRouter} from "../../src/terminal/TerminalRouter.sol";
import {VaultFixture} from "./VaultFixture.sol";

/// @notice stealth's contracts deployed fresh on a fork of BNB Chain, as the deploy scripts set them up, against the
///         chain's real third-party contracts (the EntryPoint, PancakeSwap, WBNB) and a real Flap Tax Token V3 standing
///         in for STEALTH:
///         - Deploy: StealthBurner and FeeCollector behind their proxies, and the vault behind its proxy, with a verifier
///           that accepts every proof;
///         - DeployTerminal: the router, with no adapter (private trading is off at launch);
///         - ConfigureVault: the token fee recipient, the STEALTH token listed, the swap limits and the router.
///         One address holds every role. Fork tests build on this instead of reading a deployment.
library ForkDeployment {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address internal constant ENTRY_POINT = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;
    address internal constant PANCAKE_V2_FACTORY = 0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73;
    address internal constant WBNB = 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c;
    address internal constant FLAP_PORTAL = 0xe2cE6ab80874Fa9Fa2aAE65D277Dd6B8e65C9De0;
    /// @dev A Tax Token V3 that migrated to its PancakeSwap V2 pair, with a 2% buy and sell tax (read 2026-12-15),
    ///      standing in for STEALTH.
    address internal constant STAND_IN = 0x8F4fA09A800ff2934Af9f37C6C775695de8A7777;
    /// @dev ERC-1967's implementation slot.
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    /// @dev ConfigureVault's values.
    uint256 internal constant LARGE_EXIT_THRESHOLD = 140 ether;
    uint256 internal constant STEALTH_THRESHOLD = 5_000_000 ether;
    uint256 internal constant STEALTH_WINDOW_CAP = 25_000_000 ether;
    uint256 internal constant MAX_SWAP_IN = 14 ether;
    uint256 internal constant MAX_GAS_FEE = 0.007 ether;

    struct Stealth {
        address admin;
        address token;
        StealthBurner burner;
        FeeCollector collector;
        PrivateVault vault;
        TerminalRouter router;
    }

    /// @notice The whole deployment, `admin` holding every role (the burner's keeper too) and receiving the team's
    ///         half and the token fees, with STAND_IN as STEALTH.
    function deploy(address admin) internal returns (Stealth memory s) {
        s.admin = admin;
        s.token = STAND_IN;
        s.burner = burner(s.token, admin);
        s.collector = collector(address(s.burner), admin, admin);
        s.vault = vault(admin, address(s.collector));
        s.router = terminal(address(s.vault), admin);
        vm.startPrank(admin);
        s.vault.listToken(s.token, STEALTH_THRESHOLD, STEALTH_WINDOW_CAP);
        s.vault.setSwapRouter(address(s.router));
        vm.stopPrank();
    }

    /// @notice StealthBurner behind its proxy for the Flap launch `token`, as Deploy.deployFees makes it, every role
    ///         with `admin`.
    function burner(address token, address admin) internal returns (StealthBurner) {
        StealthBurner impl = new StealthBurner(IPancakeV2Factory(PANCAKE_V2_FACTORY), IWBNB(WBNB), token);
        return StealthBurner(
            payable(new ERC1967Proxy(
                    address(impl), abi.encodeCall(StealthBurner.initialize, (admin, admin, admin, admin))
                ))
        );
    }

    /// @notice FeeCollector behind its proxy, paying `burner`, as Deploy.deployFees makes it.
    function collector(address burner_, address admin, address team) internal returns (FeeCollector) {
        FeeCollector impl = new FeeCollector(burner_);
        return FeeCollector(
            payable(new ERC1967Proxy(address(impl), abi.encodeCall(FeeCollector.initialize, (admin, admin, team))))
        );
    }

    /// @notice A vault behind its proxy with a verifier that accepts every proof, every role with `admin`, paying
    ///         `feeCollector`, with ConfigureVault's token fee recipient (`admin`) and swap limits but no router.
    function vault(address admin, address feeCollector) internal returns (PrivateVault v) {
        v = VaultFixture.deploy(admin, ENTRY_POINT, feeCollector, LARGE_EXIT_THRESHOLD).vault;
        vm.startPrank(admin);
        v.setTokenFeeRecipient(admin);
        v.setSwapLimits(MAX_SWAP_IN, MAX_GAS_FEE);
        vm.stopPrank();
    }

    /// @notice The router for `vault_`, with no adapter.
    function terminal(address vault_, address admin) internal returns (TerminalRouter router) {
        bytes memory init = abi.encodeCall(TerminalRouter.initialize, (vault_, admin, admin));
        router = TerminalRouter(payable(address(new ERC1967Proxy(address(new TerminalRouter()), init))));
    }

    // ------------------------------------------------------------------
    // The records the deploy scripts write, for the scripts that read them
    // ------------------------------------------------------------------

    /// @notice deployments/<chainid>.json, as Deploy.deployFees writes it (the keys the later scripts read).
    function deployRecord(Stealth memory s) internal returns (string memory) {
        string memory o = "fork-deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "entryPoint", ENTRY_POINT);
        vm.serializeAddress(o, "flapPortal", FLAP_PORTAL);
        vm.serializeAddress(o, "wbnb", WBNB);
        vm.serializeAddress(o, "token", s.token);
        vm.serializeAddress(o, "pair", IPancakeV2Factory(PANCAKE_V2_FACTORY).getPair(s.token, WBNB));
        vm.serializeAddress(o, "collector", address(s.collector));
        vm.serializeAddress(o, "stealthBurner", address(s.burner));
        return vm.serializeAddress(o, "vault", address(s.vault));
    }

    /// @notice deployments/<chainid>.terminal.json, as DeployTerminal writes it.
    function terminalRecord(Stealth memory s) internal returns (string memory) {
        string memory o = "fork-terminal";
        vm.serializeAddress(o, "vault", address(s.vault));
        vm.serializeAddress(o, "token", s.token);
        vm.serializeAddress(o, "routerImplementation", implementationOf(address(s.router)));
        vm.serializeAddress(o, "router", address(s.router));
        vm.serializeAddress(o, "routerAdmin", s.admin);
        return vm.serializeAddress(o, "routerUpgrader", s.admin);
    }

    /// @notice The implementation an ERC-1967 proxy points to.
    function implementationOf(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT))));
    }
}
