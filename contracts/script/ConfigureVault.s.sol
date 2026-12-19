// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/Script.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {TerminalRouter} from "../src/terminal/TerminalRouter.sol";
import {VaultLibraryCheck} from "./VaultLibraryCheck.sol";

/// @notice Sets up a freshly deployed vault, from the key holding its DEFAULT_ADMIN_ROLE, after Deploy (the fee contracts, the
///         vault) and DeployTerminal: it sets the token fee recipient, lists the STEALTH token with
///         its exit limits and its minimum shield, sets the swap limits and the gas fee's ceiling, and names the
///         router. Until the ceiling is set the vault refuses every operation (SwapLib.MIN_MAX_GAS_FEE), so this step
///         opens it. See docs/bnb/trading-terminal.md.
///
/// Usage: forge script script/ConfigureVault.s.sol --rpc-url <rpc> --account <admin> --broadcast --slow
///
/// The checks below read forge's simulation. After the broadcast, VerifyTerminal reads the chain.
///
/// Environment (each defaults to the records our own deploy writes in deployments/):
///   VAULT                 the vault proxy (default: deployments/<chainid>.vault.json)
///   TOKEN                 the STEALTH token (default: deployments/<chainid>.json)
///   ROUTER                the router (default: deployments/<chainid>.terminal.json)
///   TOKEN_FEE_RECIPIENT   receives the token exit fees (default: the fee collector's team recipient)
///   STEALTH_MIN_SHIELD    required: the least STEALTH a token shield takes, in the token's base units (1 STEALTH =
///                         1e18), above zero and at most TOKEN_THRESHOLD. Chosen before the run, about what 0.0015 BNB
///                         buys (Deploy's DEFAULT_MIN_SHIELD for BNB). The script reads no price: the router may trade
///                         no STEALTH, and a spot quote at run time can be moved just before it.
contract ConfigureVault is VaultLibraryCheck {
    /// @dev ERC-1967 implementation slot.
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    /// @notice The STEALTH token's limits: a net exit above 5M (0.5% of the supply) waits 24 hours, and net exits paid
    ///         at once are capped at 25M per 24-hour window.
    uint256 public constant TOKEN_THRESHOLD = 5_000_000 ether;
    uint256 public constant TOKEN_WINDOW_CAP = 25_000_000 ether;
    /// @notice At most 14 BNB in per swap. Buys have no cap over time.
    uint256 public constant MAX_SWAP_IN = 14 ether;
    /// @notice The gas fee's ceiling (settable from 0.0007 to 0.07 BNB): 0.007 BNB.
    uint256 public constant MAX_GAS_FEE = 0.007 ether;

    struct Plan {
        PrivateVault vault;
        address token;
        address router;
        address recipient;
        address sender;
        address implementation;
        address swapLib;
        address registrationLib;
        address adminLib;
        address merkleTreeLib;
        uint256 tokenMinShield;
    }

    function run() external returns (Plan memory p) {
        p.vault = PrivateVault(payable(vm.envOr("VAULT", _recorded(".vault.json", ".vault"))));
        p.token = vm.envOr("TOKEN", _recorded(".json", ".token"));
        p.router = vm.envOr("ROUTER", _recorded(".terminal.json", ".router"));
        p.sender = msg.sender;
        PrivateVault vault = p.vault;

        require(address(vault).code.length != 0, "no vault at VAULT");
        require(vault.hasRole(vault.DEFAULT_ADMIN_ROLE(), p.sender), "the sender is not the vault's admin");
        p.recipient = vm.envOr("TOKEN_FEE_RECIPIENT", _teamRecipient(vault.feeCollector()));
        require(p.recipient != address(0), "TOKEN_FEE_RECIPIENT is not set");
        _checkToken(p.token);
        _checkRouter(p);
        p.tokenMinShield = _tokenMinShield();

        (bool listed,,,,) = vault.tokenConfig(p.token);
        vm.startBroadcast();
        vault.setTokenFeeRecipient(p.recipient);
        if (listed) vault.setTokenLimits(p.token, TOKEN_THRESHOLD, TOKEN_WINDOW_CAP);
        else vault.listToken(p.token, TOKEN_THRESHOLD, TOKEN_WINDOW_CAP);
        vault.setTokenMinShield(p.token, p.tokenMinShield);
        vault.setSwapLimits(MAX_SWAP_IN, MAX_GAS_FEE);
        vault.setSwapRouter(p.router);
        vm.stopBroadcast();

        p.implementation = _implementation(address(vault));
        VaultLibraries memory libs = _vaultLibraries(p.implementation);
        (p.swapLib, p.registrationLib, p.adminLib, p.merkleTreeLib) =
        (libs.swapLib, libs.registrationLib, libs.adminLib, libs.merkleTreeLib);
        _checkAfter(p);
        _record(p);

        console2.log("vault", address(vault));
        console2.log("listed", p.token);
        console2.log("token min shield", p.tokenMinShield);
        console2.log("token fee recipient", p.recipient);
        console2.log("router", p.router);
    }

    /// @dev What the vault asks of a listed token that the chain can show: code, 18 decimals or fewer, a supply the
    ///      circuit's 120 bits hold.
    function _checkToken(address token) internal view {
        require(token.code.length != 0, "TOKEN: no code");
        IERC20Metadata t = IERC20Metadata(token);
        require(t.decimals() <= 18, "TOKEN: more than 18 decimals");
        require(t.totalSupply() < (1 << 120), "TOKEN: supply above the circuit's range");
    }

    /// @dev STEALTH_MIN_SHIELD, which must be set: above zero, and at most the token's large-exit threshold, as the vault
    ///      requires of every token's minimum shield (`setTokenMinShield` refuses more). Checked here, before the
    ///      broadcast, so that a wrong value stops the run before anything is sent.
    function _tokenMinShield() internal view returns (uint256 minShield) {
        (bool set, uint256 value) = _minShieldSetting();
        require(set, "STEALTH_MIN_SHIELD is not set: the least STEALTH a shield takes, in base units");
        require(value != 0, "STEALTH_MIN_SHIELD is zero");
        require(value <= TOKEN_THRESHOLD, "STEALTH_MIN_SHIELD is above the token's large-exit threshold");
        return value;
    }

    /// @dev STEALTH_MIN_SHIELD, if set.
    function _minShieldSetting() internal view virtual returns (bool set, uint256 value) {
        set = vm.envExists("STEALTH_MIN_SHIELD");
        if (set) value = vm.envUint("STEALTH_MIN_SHIELD");
    }

    /// @dev The router is for this vault. It trades nothing at launch: DeployTerminal adds no adapter.
    function _checkRouter(Plan memory p) internal view {
        require(p.router.code.length != 0, "no router at ROUTER");
        TerminalRouter router = TerminalRouter(payable(p.router));
        require(router.vault() == address(p.vault), "the router is for another vault");
    }

    function _checkAfter(Plan memory p) internal view {
        PrivateVault vault = p.vault;
        (bool listed, bool entriesPaused, uint256 threshold, uint256 cap, uint256 minShield) =
            vault.tokenConfig(p.token);
        require(listed && !entriesPaused, "after: the token is not open");
        require(threshold == TOKEN_THRESHOLD && cap == TOKEN_WINDOW_CAP, "after: the token's limits");
        require(minShield == p.tokenMinShield, "after: the token's minimum shield");
        require(vault.tokenFeeRecipient() == p.recipient, "after: the token fee recipient");
        (address router, bool swapsPaused, uint256 maxIn,, uint256 maxGas) = vault.swapState();
        require(router == p.router, "after: the router");
        require(!swapsPaused, "after: swaps are paused");
        require(maxIn == MAX_SWAP_IN, "after: the swap limits");
        require(maxGas == MAX_GAS_FEE, "after: the gas fee's ceiling");
        // The libraries run in the vault's storage: each must be this repository's build, byte for byte.
        _checkVaultLibrary(p.swapLib, "SwapLib");
        _checkVaultLibrary(p.registrationLib, "RegistrationLib");
        _checkVaultLibrary(p.adminLib, "AdminLib");
        _checkVaultLibrary(p.merkleTreeLib, "MerkleTreeLib");
    }

    function _record(Plan memory p) internal {
        string memory o = "vault-config";
        vm.serializeAddress(o, "vault", address(p.vault));
        vm.serializeAddress(o, "implementation", p.implementation);
        vm.serializeAddress(o, "swapLib", p.swapLib);
        vm.serializeAddress(o, "registrationLib", p.registrationLib);
        vm.serializeAddress(o, "adminLib", p.adminLib);
        vm.serializeAddress(o, "merkleTreeLib", p.merkleTreeLib);
        vm.serializeAddress(o, "router", p.router);
        vm.serializeAddress(o, "token", p.token);
        vm.serializeUint(o, "tokenThreshold", TOKEN_THRESHOLD);
        vm.serializeUint(o, "tokenWindowCap", TOKEN_WINDOW_CAP);
        vm.serializeUint(o, "tokenMinShield", p.tokenMinShield);
        vm.serializeAddress(o, "tokenFeeRecipient", p.recipient);
        vm.serializeUint(o, "maxSwapIn", MAX_SWAP_IN);
        string memory json = vm.serializeUint(o, "maxGasFee", MAX_GAS_FEE);
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".vault-config.json"));
    }

    function _teamRecipient(address collector) internal view returns (address recipient) {
        (bool ok, bytes memory ret) = collector.staticcall(abi.encodeWithSignature("teamRecipient()"));
        if (ok && ret.length == 32) recipient = abi.decode(ret, (address));
    }

    /// @dev An address from one of our deploy's records, or zero when the record or the key is missing (the env
    ///      variable must then be set).
    function _recorded(string memory suffix, string memory key) internal view returns (address) {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), suffix);
        if (!vm.exists(path)) return address(0);
        string memory json = vm.readFile(path);
        return vm.keyExistsJson(json, key) ? vm.parseJsonAddress(json, key) : address(0);
    }

    function _implementation(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, IMPLEMENTATION_SLOT))));
    }
}
