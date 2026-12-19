// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {Deploy} from "../script/Deploy.s.sol";
import {FeeCollector} from "../src/FeeCollector.sol";
import {StealthBurner} from "../src/burner/StealthBurner.sol";
import {IFlapTaxProcessor, IFlapTaxTokenV3, IPancakeV2Factory, IWBNB} from "../src/interfaces/IFlap.sol";
import {ForkDeployment} from "./utils/ForkDeployment.sol";

/// @dev The processor's wallet split, as the review of 2026-12-15 read it on chain 56; only the Portal may set it.
interface IFlapWalletConfig {
    function setWalletConfig(address, address, uint16, address, uint16, address, uint16) external;
}

/// Deploy with TOKEN set, without touching the process's environment (tests run in parallel).
contract DeployWithToken is Deploy {
    address immutable token;

    constructor(address token_) {
        token = token_;
    }

    function _token() internal view override returns (address) {
        return token;
    }
}

/// Exposes the post-deploy check of `deployFees`.
contract DeployFeesHarness is Deploy {
    function checkFees(Deployed memory d, FeeRoles memory r) external view {
        _checkFees(d, r);
    }
}

/// @notice Deploy's checks of the STEALTH token and of the fee contracts on a fork of BNB Chain. The team launches
///         STEALTH on Flap itself, so the launch's choices (rates, where the tax goes) are not refused by `check`; what
///         the burner needs is: a clone of Flap's Tax Token V3 implementation that the Portal records as one, its tax
///         processor the Portal's, its main pool its PancakeSwap V2 pair against WBNB. `taxIsSet` then reads whether the
///         whole tax goes to the collector. Real launches stand in for STEALTH. SKIP_FORK=true skips the suite.
contract DeployCheckForkTest is Test {
    address constant USDT = 0x55d398326f99059fF775485246999027B3197955;
    address constant TAX_TOKEN_V3 = 0x024f18294970B5c76c0691b87f138A0317156422;
    /// @dev A Tax Token V3 still on Flap's bonding curve (read 2026-12-15).
    address constant ON_CURVE = 0x3e0A7159fb4C320B02804dEE234CA36755c77777;

    Deploy deploy;
    bool skipped;
    address team = makeAddr("team");
    address collector = makeAddr("collector");

    function setUp() public {
        if (vm.envOr("SKIP_FORK", false)) {
            skipped = true;
            return;
        }
        vm.createSelectFork(vm.envOr("BSC_RPC", string("https://bsc-rpc.publicnode.com")));
        deploy = new Deploy();
    }

    function test_aMigratedLaunchChecksOut() public {
        vm.skip(skipped);
        deploy.check(ForkDeployment.STAND_IN);
    }

    function test_aLaunchOnTheCurveChecksOut() public {
        vm.skip(skipped);
        deploy.check(ON_CURVE);
    }

    function test_aTokenThatIsNoFlapLaunchIsRefused() public {
        vm.skip(skipped);
        vm.expectRevert(bytes("check: STEALTH is not a clone of Flap's Tax Token V3"));
        deploy.check(USDT);
    }

    /// @notice Anyone can deploy a clone of the implementation: the Portal has no record of it.
    function test_aCloneThePortalDidNotMakeIsRefused() public {
        vm.skip(skipped);
        address fake = makeAddr("fake clone");
        vm.etch(fake, abi.encodePacked(hex"363d3d373d3d3d363d73", TAX_TOKEN_V3, hex"5af43d82803e903d91602b57fd5bf3"));
        vm.expectRevert(bytes("check: the Portal does not record a Tax Token V3"));
        deploy.check(fake);
    }

    function test_aProcessorNotOwnedByThePortalIsRefused() public {
        vm.skip(skipped);
        address tp = IFlapTaxTokenV3(ForkDeployment.STAND_IN).taxProcessor();
        vm.mockCall(tp, abi.encodeCall(IFlapTaxProcessor.owner, ()), abi.encode(makeAddr("someone")));
        vm.expectRevert(bytes("check: the tax processor is not the Portal's"));
        deploy.check(ForkDeployment.STAND_IN);
    }

    function test_aMainPoolThatIsNotThePairIsRefused() public {
        vm.skip(skipped);
        vm.mockCall(
            ForkDeployment.STAND_IN, abi.encodeCall(IFlapTaxTokenV3.mainPool, ()), abi.encode(makeAddr("elsewhere"))
        );
        vm.expectRevert(bytes("check: the main pool is not its PancakeSwap V2 pair against WBNB"));
        deploy.check(ForkDeployment.STAND_IN);
    }

    function test_theFeesNeedTheTokenNamed() public {
        vm.skip(skipped);
        vm.expectRevert(bytes("set TOKEN to the STEALTH token's address"));
        deploy.deployFees();
    }

    /// @notice The burner is bound to the token for good: `deployFees` stops before anything is sent when the launch's
    ///         tax does not go whole to the planned collector (here the stand-in pays its own launcher).
    function test_theFeesNeedTheWholeTax() public {
        vm.skip(skipped);
        DeployWithToken d = new DeployWithToken(ForkDeployment.STAND_IN);
        vm.expectRevert(bytes("deployFees: the token's tax does not go whole to the collector"));
        d.deployFees();
    }

    /// @notice The tax asked for: all of it to the collector, nothing burned, pooled, shared out or paid as commission.
    function test_theTaxIsReadFromTheProcessor() public {
        vm.skip(skipped);
        address token = ForkDeployment.STAND_IN;
        address tp = IFlapTaxTokenV3(token).taxProcessor();
        assertFalse(deploy.taxIsSet(token, collector), "paid to the launcher");

        vm.mockCall(tp, abi.encodeCall(IFlapTaxProcessor.marketAddress, ()), abi.encode(collector));
        IFlapTaxProcessor.WalletConfig memory w = IFlapTaxProcessor(tp).getWalletConfig();
        assertEq(w.bps0, 10_000, "the stand-in pays its market share to one wallet");
        w.wallet0 = collector;
        vm.mockCall(tp, abi.encodeCall(IFlapTaxProcessor.getWalletConfig, ()), abi.encode(w));
        IFlapTaxProcessor.FeeConfig memory c = IFlapTaxProcessor(tp).feeConfig();
        assertEq(c.marketBps, 10_000, "the stand-in pays its whole tax to its market address");
        assertTrue(deploy.taxIsSet(token, collector));

        IFlapTaxProcessor.FeeConfig memory shared = c;
        (shared.marketBps, shared.deflationBps) = (5_000, 5_000);
        vm.mockCall(tp, abi.encodeCall(IFlapTaxProcessor.feeConfig, ()), abi.encode(shared));
        assertFalse(deploy.taxIsSet(token, collector), "half burned by Flap");

        vm.mockCall(tp, abi.encodeCall(IFlapTaxProcessor.feeConfig, ()), abi.encode(c));
        vm.mockCall(tp, abi.encodeCall(IFlapTaxProcessor.commissionReceiver, ()), abi.encode(makeAddr("integrator")));
        assertFalse(deploy.taxIsSet(token, collector), "a commission");
    }

    /// @notice Flap's processor can split the market share among up to four wallets (`setWalletConfig`, which only the
    ///         Portal calls, from the launch's parameters). A split that sends half to another wallet is not the whole
    ///         tax to the collector, though the market address and the fee config read as before.
    function test_aWalletSplitIsNotTheWholeTax() public {
        vm.skip(skipped);
        address token = ForkDeployment.STAND_IN;
        address tp = IFlapTaxTokenV3(token).taxProcessor();
        vm.prank(ForkDeployment.FLAP_PORTAL);
        IFlapWalletConfig(tp).setWalletConfig(collector, makeAddr("other"), 5_000, address(0), 0, address(0), 0);
        assertEq(IFlapTaxProcessor(tp).marketAddress(), collector, "the market address is the collector");
        assertFalse(deploy.taxIsSet(token, collector), "half goes to another wallet");

        vm.prank(ForkDeployment.FLAP_PORTAL);
        IFlapWalletConfig(tp).setWalletConfig(collector, address(0), 0, address(0), 0, address(0), 0);
        assertTrue(deploy.taxIsSet(token, collector), "one wallet, the collector");
    }

    /// @notice `checkTax` reads the token's own processor: a token that is no Flap launch, whose processor says what
    ///         `taxIsSet` asks, is refused before its processor is read.
    function test_checkTaxRefusesATokenThatIsNoFlapLaunch() public {
        vm.skip(skipped);
        address deployer = makeAddr("deployer");
        FakeTaxProcessor tp = new FakeTaxProcessor(deploy.predict(deployer, block.chainid).collector);
        FakeTaxToken token = new FakeTaxToken(address(tp));
        DeployWithToken d = new DeployWithToken(address(token));
        vm.expectRevert(bytes("check: STEALTH is not a clone of Flap's Tax Token V3"));
        d.checkTax(deployer);
    }

    /// @notice `deployFees` makes UPGRADER, the vault's upgrader, the upgrader of both (UPGRADER_ROLE, its own admin),
    ///         and checks the roles, the wiring and the fresh state: anything else is refused.
    function test_theFeeContractsAreChecked() public {
        vm.skip(skipped);
        DeployFeesHarness h = new DeployFeesHarness();
        address token = ForkDeployment.STAND_IN;
        address admin = makeAddr("admin");
        Deploy.FeeRoles memory r = Deploy.FeeRoles({
            admin: admin,
            upgrader: makeAddr("upgrader"),
            guardian: makeAddr("guardian"),
            keeper: makeAddr("keeper"),
            team: team
        });
        Deploy.Deployed memory d = _fees(token, r);
        h.checkFees(d, r);

        // Memory structs are references: each wrong set of roles is a copy of its own.
        Deploy.FeeRoles memory wrong = _copy(r);
        wrong.upgrader = admin;
        d = _fees(token, wrong);
        vm.expectRevert(bytes("deployFees: the burner's roles"));
        h.checkFees(d, r);

        wrong = _copy(r);
        wrong.keeper = makeAddr("someone else");
        d = _fees(token, wrong);
        vm.expectRevert(bytes("deployFees: the burner's roles"));
        h.checkFees(d, r);

        d = _fees(token, r);
        Deploy.Deployed memory other = _fees(token, r);
        (d.collector, d.collectorImplementation) = (other.collector, other.collectorImplementation);
        vm.expectRevert(bytes("deployFees: the collector's burner"));
        h.checkFees(d, r);
    }

    function _copy(Deploy.FeeRoles memory r) internal pure returns (Deploy.FeeRoles memory c) {
        c = Deploy.FeeRoles({
            admin: r.admin, upgrader: r.upgrader, guardian: r.guardian, keeper: r.keeper, team: r.team
        });
    }

    /// @dev StealthBurner and FeeCollector behind their proxies for `token`, as `deployFees` makes them, with `r`.
    function _fees(address token, Deploy.FeeRoles memory r) internal returns (Deploy.Deployed memory d) {
        d.token = token;
        d.burnerImplementation = address(
            new StealthBurner(IPancakeV2Factory(ForkDeployment.PANCAKE_V2_FACTORY), IWBNB(ForkDeployment.WBNB), token)
        );
        d.burner = address(
            new ERC1967Proxy(
                d.burnerImplementation,
                abi.encodeCall(StealthBurner.initialize, (r.admin, r.upgrader, r.guardian, r.keeper))
            )
        );
        d.collectorImplementation = address(new FeeCollector(d.burner));
        d.collector = address(
            new ERC1967Proxy(
                d.collectorImplementation, abi.encodeCall(FeeCollector.initialize, (r.admin, r.upgrader, r.team))
            )
        );
    }
}

/// @dev A token that names a processor, and a processor that says the whole tax goes to `market`: what a fake launch
///      would answer.
contract FakeTaxToken {
    address public taxProcessor;

    constructor(address tp) {
        taxProcessor = tp;
    }
}

contract FakeTaxProcessor {
    address public marketAddress;
    address public commissionReceiver;

    constructor(address market) {
        marketAddress = market;
    }

    function feeConfig() external pure returns (IFlapTaxProcessor.FeeConfig memory c) {
        c.marketBps = 10_000;
    }

    function getWalletConfig() external view returns (IFlapTaxProcessor.WalletConfig memory w) {
        (w.wallet0, w.bps0) = (marketAddress, 10_000);
    }
}
