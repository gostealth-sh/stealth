// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {DepositBox} from "../src/deposit/DepositBox.sol";
import {DepositFactory} from "../src/deposit/DepositFactory.sol";

/// @notice Deploys the private deposit addresses' factory (docs/bnb/deposit-addresses.md): its implementation and its
///         ERC-1967 proxy, initialised with the vault, its roles and the cap per deposit. Records
///         deployments/<chainid>.deposits.json. It touches nothing else.
///
/// Environment:
///   VAULT    the vault proxy (default: deployments/<chainid>.vault.json, which Deploy writes)
///
/// Usage: forge clean && forge script script/DeployDeposits.s.sol --rpc-url <rpc> --account <admin> --broadcast --slow
///
/// The roles go to the sender, as the router's (decided on 2026-11-10): admin (the cap, the roles), upgrader and
/// guardian. The checks below read forge's simulation; after the broadcast, `check(address)` reads the chain.
contract DeployDeposits is Script {
    /// @notice The largest amount one deposit may shield: 7 BNB, the 50 HYPE decided on 2026-11-10 at 2026-12-15's rate.
    uint256 internal constant MAX_DEPOSIT = 7 ether;

    function run() external returns (DepositFactory factory) {
        address admin = msg.sender;
        vm.startBroadcast();
        DepositFactory impl = new DepositFactory();
        address vault = _vault();
        require(vault.code.length != 0, "no vault at VAULT");
        bytes memory init = abi.encodeCall(DepositFactory.initialize, (vault, admin, admin, admin, MAX_DEPOSIT));
        factory = DepositFactory(payable(address(new ERC1967Proxy(address(impl), init))));
        vm.stopBroadcast();
        check(address(factory));
        _record(factory, impl, admin);
    }

    /// @notice What the deployed factory must be; also run alone against the chain after the broadcast.
    function check(address proxy) public view {
        DepositFactory f = DepositFactory(payable(proxy));
        require(address(f.vault()) == _vault(), "vault");
        require(f.maxDeposit() == MAX_DEPOSIT, "maxDeposit");
        require(!f.paused(), "paused");
        require(f.boxCodeHash() == keccak256(type(DepositBox).creationCode), "box code hash");
        // The implementation behind the proxy, and its code as this repository builds it.
        address impl = address(
            uint160(uint256(vm.load(proxy, 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc)))
        );
        require(impl != address(0), "no implementation");
        console2.log("factory (proxy)", proxy);
        console2.log("implementation", impl);
        console2.log("box code hash");
        console2.logBytes32(f.boxCodeHash());
    }

    /// @notice After the broadcast, against the chain: the checks above, the roles, and the implementation's code against
    ///         this repository's, byte for byte (rebuilt in the simulation).
    function verify(address proxy, address admin) external {
        check(proxy);
        DepositFactory f = DepositFactory(payable(proxy));
        require(f.hasRole(f.DEFAULT_ADMIN_ROLE(), admin), "admin role");
        require(f.hasRole(f.UPGRADER_ROLE(), admin), "upgrader role");
        require(f.hasRole(f.GUARDIAN_ROLE(), admin), "guardian role");
        require(f.getRoleAdmin(f.UPGRADER_ROLE()) == f.UPGRADER_ROLE(), "the upgrader's admin");
        address impl = address(
            uint160(uint256(vm.load(proxy, 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc)))
        );
        DepositFactory rebuilt = new DepositFactory();
        // UUPS keeps the implementation's own address in its code (OpenZeppelin's `__self` immutable): the rebuilt copy
        // carries its own, so it is set to the deployed one before the codes are compared.
        bytes memory code = _replaceAddress(address(rebuilt).code, address(rebuilt), impl);
        require(keccak256(impl.code) == keccak256(code), "implementation code differs from this repository's");
        console2.log("verified: roles, settings, and the implementation's code byte for byte (its own address aside)");
    }

    /// @dev `code` with every 20-byte occurrence of `from` written as `to`; refuses code that does not hold `from` once.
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

    function _record(DepositFactory factory, DepositFactory impl, address admin) internal {
        string memory o = "deposits";
        vm.serializeAddress(o, "depositFactory", address(factory));
        vm.serializeAddress(o, "implementation", address(impl));
        vm.serializeAddress(o, "vault", address(factory.vault()));
        vm.serializeAddress(o, "admin", admin);
        vm.serializeBytes32(o, "boxCodeHash", factory.boxCodeHash());
        string memory json = vm.serializeUint(o, "maxDeposit", MAX_DEPOSIT);
        vm.writeJson(json, string.concat("deployments/", vm.toString(block.chainid), ".deposits.json"));
    }

    /// @dev VAULT, else the vault Deploy recorded.
    function _vault() internal view returns (address) {
        address vault = vm.envOr("VAULT", address(0));
        if (vault != address(0)) return vault;
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".vault.json");
        require(vm.exists(path), "set VAULT (or run Deploy first)");
        return vm.parseJsonAddress(vm.readFile(path), ".vault");
    }
}
