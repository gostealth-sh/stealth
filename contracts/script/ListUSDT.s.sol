// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";

import {PrivateVault} from "../src/PrivateVault.sol";

/// @notice Lists USDT on BNB Chain in the vault (docs/bnb/aster-perps.md, decision D3), from the key holding the vault's
///         DEFAULT_ADMIN_ROLE: what Aster pays back in USDT then becomes a USDT note through a perps In box. It sets the
///         token's large-exit threshold, its window cap and its minimum shield, in the dollar terms of the vault's BNB
///         limits (below). Records deployments/<chainid>.usdt.json.
///
/// Usage: forge script script/ListUSDT.s.sol --rpc-url <rpc> --account <admin> --broadcast --slow
/// Then, with no key: forge script script/ListUSDT.s.sol --sig 'verify()' --rpc-url <rpc>
///
/// Environment:
///   VAULT   the vault proxy (default: deployments/<chainid>.vault.json)
contract ListUSDT is Script {
    uint256 internal constant BSC = 56;
    uint256 internal constant LOCAL = 31337;

    /// @dev Binance-Peg BSC-USD, 18 decimals. A plain BEP-20: no fee on transfer, no pause, no blacklist, no proxy; its
    ///      owner can mint. Its code, read on 2026-12-17, is what test/ListUSDTFork.t.sol shielded exactly.
    address internal constant USDT = 0x55d398326f99059fF775485246999027B3197955;
    bytes32 internal constant USDT_CODEHASH = 0x97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59;

    /// @notice The vault's BNB limits, as Deploy set them on chain 56 (read on 2026-12-17): a net exit above 140 BNB
    ///         waits 24 hours, at most 700 BNB is paid at once per 24-hour window, and a shield takes at least
    ///         0.0015 BNB. At 444.53 USD per BNB (Chainlink's BNB / USD feed on BNB Chain at block 139,950,848; the
    ///         PancakeSwap V2 WBNB/USDT pair gave 445.68 at the same block) these are 62,234.88 USD, 311,174.41 USD and
    ///         0.667 USD. USDT's limits are the same, rounded down to two significant figures.
    uint256 public constant USDT_THRESHOLD = 62_000 ether;
    uint256 public constant USDT_WINDOW_CAP = 310_000 ether;
    uint256 public constant USDT_MIN_SHIELD = 0.66 ether;

    function run() external returns (PrivateVault vault) {
        vault = _vault();
        require(address(vault).code.length != 0, "no vault at VAULT");
        require(vault.hasRole(vault.DEFAULT_ADMIN_ROLE(), msg.sender), "the sender is not the vault's admin");
        _checkToken();

        (bool listed,,,,) = vault.tokenConfig(USDT);
        vm.startBroadcast();
        if (listed) vault.setTokenLimits(USDT, USDT_THRESHOLD, USDT_WINDOW_CAP);
        else vault.listToken(USDT, USDT_THRESHOLD, USDT_WINDOW_CAP);
        vault.setTokenMinShield(USDT, USDT_MIN_SHIELD);
        vm.stopBroadcast();

        _checkAfter(vault);
        if (vm.isContext(VmSafe.ForgeContext.ScriptDryRun)) console2.log("dry run: no record written");
        else _record(vault);
        console2.log("vault", address(vault));
        console2.log("listed USDT", USDT);
    }

    /// @notice After the broadcast, against the chain: USDT is the code read, listed, open and with these limits.
    function verify() external view {
        PrivateVault vault = _vault();
        _checkToken();
        _checkAfter(vault);
        console2.log("verified: USDT listed in the vault with its threshold, window cap and minimum shield");
    }

    /// @dev What the vault asks of a listed token that the chain can show: code, 18 decimals or fewer, a supply the
    ///      circuit's 120 bits hold; and the code this listing was tested with.
    function _checkToken() internal view {
        require(block.chainid == BSC || block.chainid == LOCAL, "USDT is BNB Chain's");
        require(USDT.codehash == USDT_CODEHASH, "USDT's code changed");
        IERC20Metadata t = IERC20Metadata(USDT);
        require(t.decimals() == 18, "USDT: not 18 decimals");
        require(t.totalSupply() < (1 << 120), "USDT: supply above the circuit's range");
    }

    function _checkAfter(PrivateVault vault) internal view {
        (bool listed, bool entriesPaused, uint256 threshold, uint256 cap, uint256 minShield) = vault.tokenConfig(USDT);
        require(listed && !entriesPaused, "after: USDT is not open");
        require(threshold == USDT_THRESHOLD && cap == USDT_WINDOW_CAP, "after: USDT's limits");
        require(minShield == USDT_MIN_SHIELD, "after: USDT's minimum shield");
    }

    function _record(PrivateVault vault) internal {
        string memory o = "usdt";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "vault", address(vault));
        vm.serializeAddress(o, "token", USDT);
        vm.serializeBytes32(o, "codehash", USDT_CODEHASH);
        vm.serializeUint(o, "decimals", 18);
        vm.serializeString(o, "threshold", vm.toString(USDT_THRESHOLD));
        vm.serializeString(o, "windowCap", vm.toString(USDT_WINDOW_CAP));
        string memory json = vm.serializeString(o, "minShield", vm.toString(USDT_MIN_SHIELD));
        vm.writeJson(json, _recordPath());
    }

    function _recordPath() internal view virtual returns (string memory) {
        return string.concat("deployments/", vm.toString(block.chainid), ".usdt.json");
    }

    /// @dev VAULT, else the vault Deploy recorded.
    function _vault() internal view virtual returns (PrivateVault) {
        address v = vm.envOr("VAULT", address(0));
        if (v == address(0)) {
            string memory path = string.concat("deployments/", vm.toString(block.chainid), ".vault.json");
            require(vm.exists(path), "set VAULT (or run Deploy first)");
            v = vm.parseJsonAddress(vm.readFile(path), ".vault");
        }
        return PrivateVault(payable(v));
    }
}
