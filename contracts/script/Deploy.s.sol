// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Script, console2} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {VerifierCheck} from "./VerifierCheck.sol";
import {VaultLibraryCheck} from "./VaultLibraryCheck.sol";
import {FeePins} from "./FeePins.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPoseidon2} from "poseidon2-evm/IPoseidon2.sol";
import {LibPoseidon2} from "poseidon2-evm/bn254/solidity/LibPoseidon2.sol";
import {Field} from "poseidon2-evm/bn254/solidity/Field.sol";

import {PrivateVault} from "../src/PrivateVault.sol";
import {IPoseidon2Hash4} from "../src/interfaces/IPoseidon2Hash4.sol";
import {FeeCollector} from "../src/FeeCollector.sol";
import {StealthBurner} from "../src/burner/StealthBurner.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {IEntryPoint} from "../src/interfaces/IERC4337.sol";
import {
    FlapTokenState,
    IFlapPortal,
    IFlapTaxProcessor,
    IFlapTaxTokenV3,
    IPancakeV2Factory
} from "../src/interfaces/IFlap.sol";

interface ICreateX {
    function deployCreate3(bytes32 salt, bytes memory initCode) external payable returns (address newContract);
}

/// @notice Deploys stealth on BNB Chain (56), or on a fork of it (Flap and PancakeSwap exist only there): the private BNB
///         vault, the fee collector that pays the team half the vault's BNB fees and sends the other half to the burner,
///         and StealthBurner, which buys STEALTH on its PancakeSwap V2 pair and burns it (docs/bnb/fees.md).
///
/// STEALTH is not launched here: the team launches it on Flap as a Tax Token V3 and gives its address (TOKEN). Its
/// launch's choices (rates, name, metadata) are the team's, and nothing here refuses them. What is checked is what the
/// burner needs: STEALTH must be a Flap Tax Token V3 (a clone of the pinned implementation, recorded by Flap's Portal as
/// one, its tax processor the Portal's and the token's) quoted in WBNB, its main pool the PancakeSwap V2 pair of the
/// pinned factory. Where the tax goes, the collector as the only receiver, is the launch's choice and read by
/// `checkTax`.
///
/// The vault does not need STEALTH, so it goes first. The collector's and the burner's addresses are fixed in advance:
/// the vault is wired to the collector from the start (exit fees swept before it exists wait at that address), and the
/// collector's can be named as the launch's tax receiver. The steps:
///   1. `plan(deployer, chainId)`: the planned addresses.
///   2. DeployVerifier: deploys the 10,000-run verifier and its two libraries, checks them, and writes
///      deployments/<chainId>.verifier.json (the verifier and the libraries it is linked to).
///   3. `run()`: checks the verifier again (its code and its libraries' byte for byte against this repository's
///      artifacts, see VerifierCheck), then deploys the hashers and the vault behind its proxy, checks the libraries
///      the vault is linked to byte for byte (VaultLibraryCheck), and writes deployments/<chainId>.vault.json. The
///      hashers are their 10,000-run artifacts from out/, as the collector's implementation is: compiled with this
///      script they would be the 200-run build, about 6,000 gas dearer per hash.
///   4. The team launches STEALTH on Flap, outside these scripts, naming the planned collector as its tax receiver.
///   5. `check(token)`: verifies that the burner can trade the token, and Flap's and PancakeSwap's code, on-chain (read
///      only).
///   6. `deployFees()`: checks the token again, deploys StealthBurner and then FeeCollector, each behind an ERC-1967
///      proxy at its planned address, and writes deployments/<chainId>.json. It deploys their 10,000-run artifacts
///      from out/, not code compiled with this script (which imports the vault and so is built at 200 runs).
///   6b. `checkTax(deployer)`, with TOKEN set: whether the token's whole tax goes to the collector planned for
///      `deployer` (read only).
///   7. DeployTerminal, then ConfigureVault from the ADMIN key: the router, then the vault's token listing and STEALTH's
///      minimum shield, swap limits and router (see those scripts). Until ConfigureVault runs the vault refuses every
///      operation.
///
/// Environment:
///   TOKEN                       STEALTH's address, required for `deployFees` and `checkTax`
///   TOKEN_NAME                  the vault's EIP-712 domain name, default "stealth"
///   TEAM_RECIPIENT              the team's half of the fees; required by `deployFees`
///   ADMIN, UPGRADER             grant roles / replace the vault's implementation; required on BNB Chain. ADMIN is also
///                               the collector's and the burner's admin (the team recipient, the burner's keeper and
///                               guardian roles); UPGRADER is also their upgrader (UPGRADER_ROLE)
///   GUARDIAN                    pauses spends, payouts and entries, stops exits, pauses the burner's buys; required on
///                               BNB Chain, so that the deploy key keeps no role there; the deployer elsewhere
///   KEEPER                      the keeper's address, which alone may make the burner buy; required on BNB Chain
///   LARGE_EXIT_THRESHOLD        an exit paying out more than this waits 24 hours, default 140 BNB
///   NATIVE_WINDOW_CAP           BNB exits paid at once per 24-hour window; one that would go above waits 24 hours,
///                               default 700 BNB (five times the threshold, as the STEALTH token's limits)
///   MIN_SHIELD                  the least BNB a shield takes, default 0.0015 BNB; the admin can change it later
///   DEPLOY_VERSION              salt namespace, default "stealth-v1"; change it to redeploy on the same chain
/// Every stealth contract that others must know in advance goes through CreateX's CREATE3 with a salt guarded by the
/// deployer's address and the chain ID, so its address depends only on (deployer, chain, DEPLOY_VERSION) and nobody
/// else can deploy at it.
contract Deploy is VerifierCheck, VaultLibraryCheck {
    ICreateX constant CREATEX = ICreateX(0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed);
    bytes32 constant CREATE3_PROXY_HASH = keccak256(hex"67363d3d37363d34f03d5260086018f3");
    /// @dev ERC-1967's implementation slot.
    bytes32 constant ERC1967_IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    // BNB Chain (56). Read on-chain on 2026-12-15: see docs/bnb/flap.md and docs/bnb/chain.md.
    uint256 constant BSC = 56;
    address constant ENTRY_POINT = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;
    /// @dev Flap's Portal: it creates every launch, keeps its record and owns its tax processor. A proxy that Flap's
    ///      Safe upgrades, so its implementation is not pinned: what the deploy trusts of it is its record of the token.
    address constant FLAP_PORTAL = 0xe2cE6ab80874Fa9Fa2aAE65D277Dd6B8e65C9De0;
    /// @dev Every Tax Token V3 is an EIP-1167 clone of this implementation, which is not upgradeable (source on
    ///      Sourcify). A launch made with a later implementation is refused here: re-run the fork tests, then pin it.
    address constant FLAP_TAX_TOKEN_V3 = 0x024f18294970B5c76c0691b87f138A0317156422;
    bytes32 constant FLAP_TAX_TOKEN_V3_CODEHASH = 0xb530a7e0ff0d6ab435a5ec71f2b04092937735e23a0fb3a0746724ce9b875b4a;
    /// @dev The Portal's `tokenVersion` of a Tax Token V3 (TOKEN_TAXED_V3), and its statuses on the curve and on the DEX.
    uint8 constant FLAP_TOKEN_TAXED_V3 = 6;
    uint8 constant FLAP_STATUS_TRADABLE = 1;
    uint8 constant FLAP_STATUS_DEX = 4;
    /// @dev PancakeSwap V2, where every Tax Token V3 migrates, against WBNB.
    address constant PANCAKE_V2_FACTORY = 0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73;
    bytes32 constant PANCAKE_V2_FACTORY_CODEHASH = 0x9e8d17faaee69b053be6ac65b2b2c317741d770cb5fbdd9512536d17e9e076ca;
    address constant WBNB = 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c;
    bytes32 constant WBNB_CODEHASH = 0xb7d84205eaaf83ce7b3940c6beaad6d22790255e34a9a2b486aa8cdfff118fe6;
    /// @dev CreateX's canonical code (the hash its README publishes), and EntryPoint v0.8's code on BNB Chain: it embeds
    ///      the chain's EIP-712 domain, so the hash is per chain. See docs/bnb/dependency-check.md.
    bytes32 constant CREATEX_CODEHASH = 0xbd8a7ea8cfca7b4e5f5041d7d4b17bc317c5ce42cfbc42066a00cf26b43eb53f;
    bytes32 constant BSC_ENTRY_POINT_CODEHASH = 0x9db0e60a88795050d924820a77335fd296a2a77ca6fcccb9c46c760c1fdbed21;

    /// @dev The least BNB a shield takes, unless MIN_SHIELD says otherwise: every shield inserts a pair of leaves, so
    ///      dust costs its sender at least this, locked in a note.
    uint256 constant DEFAULT_MIN_SHIELD = 0.0015 ether;
    /// @dev An EIP-1167 minimal proxy, as Flap's Portal clones its token implementation.
    bytes constant CLONE_PREFIX = hex"363d3d373d3d3d363d73";
    bytes constant CLONE_SUFFIX = hex"5af43d82803e903d91602b57fd5bf3";
    /// @dev The share of the tax a launch should pay its receiver: all of it (docs/bnb/migration-plan.md, D1).
    uint16 constant ALL_BPS = 10_000;
    /// @dev Noir's Poseidon2::hash of [1, 2], [1, 2, 3] and [1, 2, 3, 4] (noir-lang/poseidon v0.3.0, the vectors of
    ///      test/NoteHash.t.sol): the hashers must compute these.
    uint256 constant HASH_2_OF_12 = 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383;
    uint256 constant HASH_3_OF_123 = 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8;
    uint256 constant HASH_4_OF_1234 = 0x130bf204a32cac1f0ace56c78b731aa3809f06df2731ebcf6b3464a15788b1b9;
    /// @dev How many pseudo-random inputs each hash is checked on against the reference compiled into this script.
    uint256 constant REFERENCE_INPUTS = 8;
    /// @dev BN254's scalar field: the vault hashes only its elements.
    uint256 constant FIELD_MODULUS = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    /// @dev The hashers' artifacts: out/<file>/<name>[.<profile>].json.
    string constant HASHER_FILE = "Poseidon2Yul.sol";
    string constant HASHER_NAME = "Poseidon2Yul_BN254";
    string constant HASHER4_FILE = "Poseidon2Hash4.sol";
    string constant HASHER4_NAME = "Poseidon2Hash4";
    /// @dev The optimizer runs every contract but the vault is built with (foundry.toml).
    uint256 constant OPTIMIZER_RUNS = 10_000;

    struct Planned {
        address hasher;
        address collector;
        address burner;
        address vault;
    }

    struct Deployed {
        address hasher;
        address hasher4;
        address verifier;
        address collector;
        address collectorImplementation;
        address burner;
        address burnerImplementation;
        address implementation;
        address vault;
        address token;
    }

    /// @dev Who the collector and the burner answer to.
    struct FeeRoles {
        address admin;
        address upgrader;
        address guardian;
        address keeper;
        address team;
    }

    // ------------------------------------------------------------------
    // Plan
    // ------------------------------------------------------------------

    /// @notice Addresses of the stealth contracts `run` will deploy for `deployer` on `chainId`. Needs no RPC.
    function predict(address deployer, uint256 chainId) public view returns (Planned memory p) {
        p.hasher = _predict(deployer, chainId, _salt(deployer, "poseidon2-hasher"));
        p.collector = _predict(deployer, chainId, _salt(deployer, "fee-collector"));
        p.burner = _predict(deployer, chainId, _salt(deployer, "stealth-burner"));
        p.vault = _predict(deployer, chainId, _salt(deployer, "vault"));
    }

    /// @notice Prints `predict` and writes it to deployments/<chainId>.planned.json.
    function plan(address deployer, uint256 chainId) external {
        Planned memory p = predict(deployer, chainId);
        string memory o = "planned";
        vm.serializeUint(o, "chainId", chainId);
        vm.serializeAddress(o, "deployer", deployer);
        vm.serializeString(o, "version", _version());
        vm.serializeAddress(o, "hasher", p.hasher);
        vm.serializeAddress(o, "collector", p.collector);
        vm.serializeAddress(o, "stealthBurner", p.burner);
        string memory json = vm.serializeAddress(o, "vault", p.vault);
        string memory path = string.concat("deployments/", vm.toString(chainId), ".planned.json");
        vm.writeJson(json, path);
        console2.log("planned addresses written to", path);
    }

    // ------------------------------------------------------------------
    // Checks, before anything is broadcast
    // ------------------------------------------------------------------

    /// @dev Flap's token implementation, PancakeSwap's V2 factory and WBNB are the code the fork tests ran against.
    function _checkFlap() internal view {
        require(
            FLAP_TAX_TOKEN_V3.codehash == FLAP_TAX_TOKEN_V3_CODEHASH, "Flap's Tax Token V3 implementation code changed"
        );
        require(FLAP_PORTAL.code.length != 0, "no Flap Portal");
        require(PANCAKE_V2_FACTORY.codehash == PANCAKE_V2_FACTORY_CODEHASH, "PancakeSwap's V2 factory code changed");
        require(WBNB.codehash == WBNB_CODEHASH, "WBNB's code changed");
        _checkCreateXAndEntryPoint();
    }

    /// @dev CreateX and the EntryPoint are the canonical code. On a local fork (another chain ID) the EntryPoint's code
    ///      embeds another domain, so only its presence is checked there.
    function _checkCreateXAndEntryPoint() internal view {
        require(address(CREATEX).codehash == CREATEX_CODEHASH, "CreateX's code differs from the canonical one");
        if (block.chainid == BSC) {
            require(ENTRY_POINT.codehash == BSC_ENTRY_POINT_CODEHASH, "the EntryPoint's code differs from v0.8's");
        } else {
            require(ENTRY_POINT.code.length != 0, "needs the EntryPoint");
        }
    }

    /// @notice Verifies that `token` is a Flap Tax Token V3 the burner can buy and burn (read only): a clone of the pinned
    ///         implementation that Flap's Portal records as a Tax Token V3, on the curve or on the DEX, quoted in BNB;
    ///         its tax processor the Portal's and this token's; its main pool its PancakeSwap V2 pair against WBNB; 18
    ///         decimals and a supply. The launch's own choices (rates, where the tax goes) are not checked here, see
    ///         `taxIsSet`. Reverts on the first mismatch.
    function checkToken(address token) public view {
        _checkFlap();
        require(
            keccak256(token.code) == keccak256(abi.encodePacked(CLONE_PREFIX, FLAP_TAX_TOKEN_V3, CLONE_SUFFIX)),
            "check: STEALTH is not a clone of Flap's Tax Token V3"
        );
        // The clone's code alone can be copied by anyone: the Portal's record and the processor's owner cannot.
        FlapTokenState memory st;
        try IFlapPortal(FLAP_PORTAL).getTokenV8Safe(token) returns (FlapTokenState memory recorded) {
            st = recorded;
        } catch {
            revert("check: the Portal does not record a Tax Token V3");
        }
        require(st.tokenVersion == FLAP_TOKEN_TAXED_V3, "check: the Portal does not record a Tax Token V3");
        require(
            st.status == FLAP_STATUS_TRADABLE || st.status == FLAP_STATUS_DEX, "check: not trading on the curve or DEX"
        );
        require(st.quoteTokenAddress == address(0), "check: not quoted in BNB");
        IFlapTaxTokenV3 t = IFlapTaxTokenV3(token);
        IFlapTaxProcessor tp = IFlapTaxProcessor(t.taxProcessor());
        require(tp.taxToken() == token && tp.owner() == FLAP_PORTAL, "check: the tax processor is not the Portal's");
        address pair = IPancakeV2Factory(PANCAKE_V2_FACTORY).getPair(token, WBNB);
        require(
            pair != address(0) && t.mainPool() == pair && t.quoteToken() == WBNB,
            "check: the main pool is not its PancakeSwap V2 pair against WBNB"
        );
        if (st.status == FLAP_STATUS_DEX) require(st.pool == pair, "check: the Portal lists another pool");
        IERC20Metadata m = IERC20Metadata(token);
        require(m.decimals() == 18 && m.totalSupply() > 0, "check: wrong decimals or supply");
    }

    /// @notice Whether STEALTH's tax goes whole to `collector` (read only): the processor pays all of what is left after
    ///         Flap's own cut to its market address, the market share goes to one wallet, the collector (the
    ///         processor can split it among four), and no commission, dividend, burn or liquidity share is taken. Reads
    ///         the token's own processor: run `checkToken` first, as `checkTax` and `deployFees` do. Logs what it
    ///         finds; reverts only on a malformed token.
    /// @return ok True when the launch pays the tax as docs/bnb/fees.md asks.
    function taxIsSet(address token, address collector) public view returns (bool ok) {
        IFlapTaxProcessor tp = IFlapTaxProcessor(IFlapTaxTokenV3(token).taxProcessor());
        IFlapTaxProcessor.FeeConfig memory c = tp.feeConfig();
        IFlapTaxProcessor.WalletConfig memory w = tp.getWalletConfig();
        bool receiver = tp.marketAddress() == collector;
        bool oneWallet = w.wallet0 == collector && w.bps0 == ALL_BPS && w.bps1 == 0 && w.bps2 == 0 && w.bps3 == 0;
        bool whole = c.marketBps == ALL_BPS && c.deflationBps == 0 && c.lpBps == 0 && c.dividendBps == 0;
        bool noCommission = tp.commissionReceiver() == address(0);
        ok = receiver && oneWallet && whole && noCommission;
        if (!receiver) console2.log("the tax is paid to another receiver:", tp.marketAddress());
        if (!oneWallet) console2.log("the market share is split among wallets; the collector's bps:", w.bps0);
        if (!whole) console2.log("the tax is shared: market bps", c.marketBps);
        if (!noCommission) console2.log("a commission is taken for", tp.commissionReceiver());
        if (ok) console2.log("the whole tax goes to the collector", collector);
    }

    /// @notice `checkToken`, then `taxIsSet`, for TOKEN and the collector planned for `deployer`:
    ///         `forge script ... --sig "checkTax(address)" <deployer>`.
    function checkTax(address deployer) external view {
        checkToken(_token());
        require(
            taxIsSet(_token(), predict(deployer, block.chainid).collector),
            "checkTax: the token's tax does not go whole to the collector"
        );
    }

    /// @notice `checkToken`, with a log: `forge script ... --sig "check(address)" <token>`.
    function check(address token) external view {
        checkToken(token);
        console2.log("STEALTH", token, "checks out");
    }

    /// @dev The verifier in the repository must open the grand sum at 1: without it, proofs of false statements verify.
    ///      It must also draw full-width Fiat-Shamir challenges (Barretenberg 6.x), not 127-bit halves. And it must be
    ///      the pinned build of the circuit whose last two public inputs are the digest this vault computes
    ///      (TransactVerifier.t.sol): a verifier of the earlier circuit would read them as a domain separator.
    function _checkVerifierSource() internal view {
        string memory source = vm.readFile("src/verifier/TransactVerifier.sol");
        require(vm.contains(source, "NUM_SMALL_IPA_OPENING_CLAIMS = 5;"), "verifier lacks the boundary opening");
        require(
            !vm.contains(source, "mem.denominators[3] = mem.denominators[0];"), "verifier has the four-claim opening"
        );
        require(!vm.contains(source, "splitChallenge"), "verifier splits its challenges (not full-width)");
        require(
            keccak256(bytes(source)) == 0xa16ad0587b1b8b154a1f1ac89279ada984324c23f72877559432a2af09f0677e,
            "verifier: not the pinned bb 6.1.0 build of the transact circuit (see TransactVerifier.t.sol)"
        );
        require(
            vm.contains(
                source, "uint256 constant VK_HASH = 0x0aa8c4af8994b3d7195d0703077206fa2cbbc31ea44cc86131f65383dbf19421;"
            ),
            "verifier: not the pinned VK"
        );
    }

    /// @dev The deployed verifier runs exactly the 10,000-run build of this repository's verifier, linked to libraries
    ///      that run exactly this repository's ZKTranscriptLib and RelationsLib (compared byte for byte, see
    ///      VerifierCheck), accepts the repository's real proof and refuses it with one public input changed. When
    ///      DeployVerifier's record names the libraries, the verifier must be linked to those. Returns the libraries.
    function _checkVerifier(address verifier) internal returns (VerifierLibraries memory libs) {
        libs = _checkDeployedVerifier(verifier);
        string memory path = _verifierRecordPath();
        if (vm.envOr("VERIFIER", address(0)) == address(0) && vm.exists(path)) {
            string memory record = vm.readFile(path);
            if (vm.keyExistsJson(record, ".zkTranscriptLib")) {
                require(
                    vm.parseJsonAddress(record, ".zkTranscriptLib") == libs.transcript
                        && vm.parseJsonAddress(record, ".relationsLib") == libs.relations,
                    "verifier: linked to other libraries than DeployVerifier recorded"
                );
            }
        }
    }

    /// @dev The hasher runs exactly its 10,000-run artifact and computes the hashes the circuit and the vault expect.
    function _checkHasher(address hasher) internal view {
        _checkRuntime(hasher, _tenThousandRunArtifact(HASHER_FILE, HASHER_NAME), "hasher");
        _checkHasherComputes(hasher);
    }

    /// @dev The four-input hasher runs exactly its 10,000-run artifact and computes the hash the circuit expects.
    function _checkHasher4(address hasher4) internal view {
        _checkRuntime(hasher4, _tenThousandRunArtifact(HASHER4_FILE, HASHER4_NAME), "hasher4");
        _checkHasher4Computes(hasher4);
    }

    /// @dev `hasher` computes Noir's vectors, and the same hash_2 and hash_3 as poseidon2-evm's plain Solidity sponge
    ///      (LibPoseidon2), compiled into this script, on REFERENCE_INPUTS pseudo-random inputs. The byte comparison
    ///      trusts the artifact in out/; this does not: a contract that answers the known vectors and nothing else
    ///      fails here.
    function _checkHasherComputes(address hasher) internal view {
        IPoseidon2 h = IPoseidon2(hasher);
        require(h.hash_2(1, 2) == HASH_2_OF_12, "hasher: hash_2 differs from Noir's");
        require(h.hash_3(1, 2, 3) == HASH_3_OF_123, "hasher: hash_3 differs from Noir's");
        LibPoseidon2.Constants memory k = LibPoseidon2.load();
        for (uint256 i; i < REFERENCE_INPUTS; ++i) {
            uint256[] memory x = _referenceInputs(hasher, i, 3);
            require(h.hash_2(x[0], x[1]) == _referenceHash(k, x, 2), "hasher: hash_2 differs from the reference");
            require(h.hash_3(x[0], x[1], x[2]) == _referenceHash(k, x, 3), "hasher: hash_3 differs from the reference");
        }
    }

    /// @dev `hasher4` computes Noir's vector, and the same four-input hash as LibPoseidon2 on REFERENCE_INPUTS
    ///      pseudo-random inputs.
    function _checkHasher4Computes(address hasher4) internal view {
        IPoseidon2Hash4 h = IPoseidon2Hash4(hasher4);
        require(h.hash_4(1, 2, 3, 4) == HASH_4_OF_1234, "hasher4: hash_4 differs from Noir's");
        LibPoseidon2.Constants memory k = LibPoseidon2.load();
        for (uint256 i; i < REFERENCE_INPUTS; ++i) {
            uint256[] memory x = _referenceInputs(hasher4, i, 4);
            require(
                h.hash_4(x[0], x[1], x[2], x[3]) == _referenceHash(k, x, 4),
                "hasher4: hash_4 differs from the reference"
            );
        }
    }

    /// @dev `n` field elements, pseudo-random: drawn from the hasher's address and code and from the block, none of which
    ///      the artifact's author can know when writing it, so that no table of answers covers them.
    function _referenceInputs(address hasher, uint256 round, uint256 n) internal view returns (uint256[] memory x) {
        bytes32 seed = keccak256(abi.encode(hasher, hasher.codehash, block.prevrandao, block.number, round));
        x = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            x[i] = uint256(keccak256(abi.encode(seed, i))) % FIELD_MODULUS;
        }
    }

    /// @dev Noir's Poseidon2::hash of the first `n` of `x`, by LibPoseidon2's sponge.
    function _referenceHash(LibPoseidon2.Constants memory k, uint256[] memory x, uint256 n)
        internal
        pure
        returns (uint256)
    {
        Field.Type[] memory inputs = new Field.Type[](n);
        for (uint256 i; i < n; ++i) {
            inputs[i] = Field.Type.wrap(x[i]);
        }
        return Field.Type.unwrap(LibPoseidon2.hash_internal(k, inputs, n, false));
    }

    /// @dev `deployed`'s code is the artifact's runtime code, byte for byte. Neither hasher has immutables.
    function _checkRuntime(address deployed, string memory artifact, string memory what) internal view {
        require(
            keccak256(deployed.code) == keccak256(vm.parseJsonBytes(artifact, ".deployedBytecode.object")),
            string.concat(what, ": not the 10,000-run build of this repository")
        );
    }

    // ------------------------------------------------------------------
    // Deployment
    // ------------------------------------------------------------------

    /// @notice Run by the deployer after DeployVerifier, before the launch: the hasher and the vault, wired to the fee
    ///         collector's planned address. See the steps above.
    function run() external returns (Deployed memory d) {
        address verifier = _verifier();
        _checkVerifierSource();
        VerifierLibraries memory libs = _checkVerifier(verifier);
        _checkCreateXAndEntryPoint();

        vm.startBroadcast();
        address deployer = msg.sender;
        Planned memory p = predict(deployer, block.chainid);
        d.verifier = verifier;
        d.collector = p.collector;

        (d.hasher, d.hasher4) = _deployHashers(deployer, p);
        d.implementation = address(
            new PrivateVault(
                _name(),
                IVerifier(d.verifier),
                IPoseidon2(d.hasher),
                IPoseidon2Hash4(d.hasher4),
                IEntryPoint(ENTRY_POINT)
            )
        );
        d.vault = _create3(_salt(deployer, "vault"), _vaultProxyCode(d.implementation, d.collector, deployer), p.vault);
        vm.stopBroadcast();

        // The libraries forge linked the implementation to run in the vault's storage: this repository's, byte for byte.
        VaultLibraries memory vaultLibs = _checkVaultLibraries(d.implementation);
        PrivateVault vault = PrivateVault(payable(d.vault));
        require(vault.feeCollector() == p.collector, "run: the vault's fee collector");
        require(address(vault.verifier()) == d.verifier && address(vault.hasher()) == d.hasher, "run: vault wiring");

        string memory o = "vault";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "hasher", d.hasher);
        vm.serializeAddress(o, "hasher4", d.hasher4);
        vm.serializeAddress(o, "verifier", d.verifier);
        vm.serializeAddress(o, "zkTranscriptLib", libs.transcript);
        vm.serializeAddress(o, "relationsLib", libs.relations);
        vm.serializeAddress(o, "implementation", d.implementation);
        vm.serializeAddress(o, "swapLib", vaultLibs.swapLib);
        vm.serializeAddress(o, "registrationLib", vaultLibs.registrationLib);
        vm.serializeAddress(o, "adminLib", vaultLibs.adminLib);
        vm.serializeAddress(o, "merkleTreeLib", vaultLibs.merkleTreeLib);
        vm.serializeAddress(o, "collector", d.collector);
        string memory json = vm.serializeAddress(o, "vault", d.vault);
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".vault.json");
        if (_dryRun()) return d;
        vm.writeJson(json, path);
        console2.log("vault written to", path);
    }

    /// @notice Run by the deployer after the launch: StealthBurner, then the fee collector at the address the vault
    ///         already pays, which names the burner. Their implementations are the 10,000-run artifacts in out/; each
    ///         proxy goes through CREATE3 at its planned address and is initialized in its constructor, with ADMIN as
    ///         admin and UPGRADER (the vault's upgrader) as upgrader; the burner's guardian is GUARDIAN and its keeper
    ///         KEEPER. Refused unless the token's whole tax goes to the planned collector (`taxIsSet`).
    function deployFees() external returns (Deployed memory d) {
        address token = _token();
        // Every check reads only, before anything is broadcast; the verifier's check runs its artifact's constructor in
        // the simulation alone.
        address deployer = msg.sender;
        checkToken(token);
        Planned memory p = predict(deployer, block.chainid);
        // The token is launched first, with the collector's planned address as its beneficiary: the burner is bound to
        // it for good, so a launch whose tax goes elsewhere stops the run here.
        require(taxIsSet(token, p.collector), "deployFees: the token's tax does not go whole to the collector");
        bytes memory burnerCode = _artifactCode("StealthBurner.sol", "StealthBurner", FeePins.STEALTH_BURNER);
        bytes memory collectorCode = _artifactCode("FeeCollector.sol", "FeeCollector", FeePins.FEE_COLLECTOR);
        string memory record = vm.readFile(string.concat("deployments/", vm.toString(block.chainid), ".vault.json"));
        d.hasher = vm.parseJsonAddress(record, ".hasher");
        d.hasher4 = vm.parseJsonAddress(record, ".hasher4");
        d.verifier = vm.parseJsonAddress(record, ".verifier");
        d.implementation = vm.parseJsonAddress(record, ".implementation");
        d.vault = vm.parseJsonAddress(record, ".vault");
        d.token = token;

        _checkVaultRecord(d, p);
        PrivateVault vault = PrivateVault(payable(d.vault));
        require(vault.feeCollector() == p.collector, "deployFees: the vault pays elsewhere");
        FeeRoles memory r = _feeRoles(deployer);
        require(vault.hasRole(vault.UPGRADER_ROLE(), r.upgrader), "deployFees: UPGRADER is not the vault's upgrader");

        vm.startBroadcast();

        d.burnerImplementation = _create(
            abi.encodePacked(burnerCode, abi.encode(PANCAKE_V2_FACTORY, WBNB, token)),
            "deployFees: the burner's constructor reverted"
        );
        d.burner = _create3(
            _salt(deployer, "stealth-burner"),
            _proxyCode(
                d.burnerImplementation,
                abi.encodeCall(StealthBurner.initialize, (r.admin, r.upgrader, r.guardian, r.keeper))
            ),
            p.burner
        );
        d.collectorImplementation = _create(
            abi.encodePacked(collectorCode, abi.encode(d.burner)), "deployFees: the collector's constructor reverted"
        );
        d.collector = _create3(
            _salt(deployer, "fee-collector"),
            _proxyCode(
                d.collectorImplementation, abi.encodeCall(FeeCollector.initialize, (r.admin, r.upgrader, r.team))
            ),
            p.collector
        );
        vm.stopBroadcast();

        _checkFees(d, r);
        _write(d, r);
    }

    /// @dev What `deployFees` copies from `<chainId>.vault.json` into the deploy record is what `run` deployed: the vault
    ///      at its planned address, behind the recorded implementation (linked to this repository's libraries), wired to
    ///      the recorded verifier and hashers, each checked as `run` checks it.
    function _checkVaultRecord(Deployed memory d, Planned memory p) internal {
        require(d.vault == p.vault, "deployFees: the vault record names another vault");
        require(
            address(uint160(uint256(vm.load(d.vault, ERC1967_IMPLEMENTATION_SLOT)))) == d.implementation,
            "deployFees: the vault's implementation is not the recorded one"
        );
        PrivateVault vault = PrivateVault(payable(d.vault));
        require(
            address(vault.verifier()) == d.verifier && address(vault.hasher()) == d.hasher
                && address(vault.hasher4()) == d.hasher4,
            "deployFees: the vault's verifier or hashers are not the recorded ones"
        );
        _checkHasher(d.hasher);
        _checkHasher4(d.hasher4);
        _checkVaultImplementation(d);
        _checkDeployedVerifier(d.verifier);
    }

    /// @dev The vault's implementation runs exactly this repository's build of PrivateVault: its runtime code, with every
    ///      immutable zeroed, is the artifact's, linked to the libraries the implementation names (each this
    ///      repository's, see VaultLibraryCheck). Its immutables that are not its own address (EIP-712 caches that) are
    ///      read back: the recorded verifier and hashers (through the proxy, above), the EntryPoint, and TOKEN_NAME as
    ///      its EIP-712 name.
    function _checkVaultImplementation(Deployed memory d) internal view {
        VaultLibraries memory libs = _checkVaultLibraries(d.implementation);
        string memory artifact = vm.readFile(VAULT_ARTIFACT);
        string memory runtime = vm.parseJsonString(artifact, ".deployedBytecode.object");
        runtime = vm.replace(runtime, _vaultLibraryPlaceholder("SwapLib"), _hex20(libs.swapLib));
        runtime = vm.replace(runtime, _vaultLibraryPlaceholder("RegistrationLib"), _hex20(libs.registrationLib));
        runtime = vm.replace(runtime, _vaultLibraryPlaceholder("AdminLib"), _hex20(libs.adminLib));
        runtime = vm.replace(runtime, _vaultLibraryPlaceholder("MerkleTreeLib"), _hex20(libs.merkleTreeLib));
        bytes memory code = d.implementation.code;
        require(
            code.length == bytes(runtime).length / 2 - 1,
            "deployFees: the vault's implementation is not this repository's build"
        );
        string[] memory ids = vm.parseJsonKeys(artifact, ".deployedBytecode.immutableReferences");
        for (uint256 i; i < ids.length; ++i) {
            string memory refs = string.concat(".deployedBytecode.immutableReferences.", ids[i]);
            for (uint256 j; vm.keyExistsJson(artifact, string.concat(refs, "[", vm.toString(j), "]")); ++j) {
                string memory ref = string.concat(refs, "[", vm.toString(j), "]");
                uint256 at = vm.parseJsonUint(artifact, string.concat(ref, ".start"));
                uint256 length = vm.parseJsonUint(artifact, string.concat(ref, ".length"));
                for (uint256 k; k < length; ++k) {
                    code[at + k] = 0;
                }
            }
        }
        require(
            keccak256(code) == keccak256(vm.parseBytes(runtime)),
            "deployFees: the vault's implementation is not this repository's build"
        );
        PrivateVault impl = PrivateVault(payable(d.implementation));
        (, string memory name,,,,,) = impl.eip712Domain();
        require(
            address(impl.entryPoint()) == ENTRY_POINT && keccak256(bytes(name)) == keccak256(bytes(_name())),
            "deployFees: the vault's implementation has another EntryPoint or name (TOKEN_NAME)"
        );
    }

    /// @dev solc's link placeholder of the vault's library `name`.
    function _vaultLibraryPlaceholder(string memory name) internal pure returns (string memory) {
        bytes memory h = bytes(vm.toString(keccak256(bytes(string.concat("src/libraries/", name, ".sol:", name)))));
        bytes memory out = new bytes(34);
        for (uint256 i; i < 34; ++i) {
            out[i] = h[i + 2];
        }
        return string.concat("__$", string(out), "$__");
    }

    /// @dev The tree's hasher at its planned address, and the four-input hasher of token notes, both from their 10,000-run
    ///      artifacts, then checked byte for byte, against Noir's vectors, and against the reference compiled into this
    ///      script on pseudo-random inputs (the vault's constructor checks a vector of each too).
    function _deployHashers(address deployer, Planned memory p) internal returns (address hasher, address hasher4) {
        hasher = _create3(_salt(deployer, "poseidon2-hasher"), _hasherCode(), p.hasher);
        _checkHasher(hasher);
        bytes memory code = _hasher4Code();
        assembly ("memory-safe") {
            hasher4 := create(0, add(code, 0x20), mload(code))
        }
        require(hasher4 != address(0), "run: the four-input hasher's constructor reverted");
        _checkHasher4(hasher4);
    }

    /// @dev The tree hasher's creation code, from its 10,000-run artifact.
    function _hasherCode() internal view returns (bytes memory) {
        return vm.parseJsonBytes(_tenThousandRunArtifact(HASHER_FILE, HASHER_NAME), ".bytecode.object");
    }

    /// @dev The four-input hasher's creation code, from its 10,000-run artifact.
    function _hasher4Code() internal view returns (bytes memory) {
        return vm.parseJsonBytes(_tenThousandRunArtifact(HASHER4_FILE, HASHER4_NAME), ".bytecode.object");
    }

    /// @dev `name`'s artifact built at OPTIMIZER_RUNS with solc 0.8.39 from every source it was compiled from as the
    ///      repository holds it now. This script imports the vault, so it is compiled in the vault's 200-run profile, and
    ///      forge writes one artifact per profile, `<name>.json` or `<name>.<profile>.json`: the one at OPTIMIZER_RUNS
    ///      is taken, whichever its name.
    function _tenThousandRunArtifact(string memory file, string memory name) internal view returns (string memory) {
        string memory dir = string.concat("out/", file, "/", name);
        string[2] memory paths = [string.concat(dir, ".json"), string.concat(dir, ".default.json")];
        for (uint256 i; i < paths.length; ++i) {
            if (!vm.exists(paths[i])) continue;
            string memory artifact = vm.readFile(paths[i]);
            if (vm.parseJsonUint(artifact, ".metadata.settings.optimizer.runs") != OPTIMIZER_RUNS) continue;
            require(
                vm.contains(vm.parseJsonString(artifact, ".metadata.compiler.version"), "0.8.39+"),
                string.concat(name, ": not the solc 0.8.39 build")
            );
            string[] memory sources = vm.parseJsonKeys(artifact, ".metadata.sources");
            for (uint256 j; j < sources.length; ++j) {
                require(
                    vm.parseJsonBytes32(artifact, string.concat(".metadata.sources['", sources[j], "'].keccak256"))
                        == keccak256(bytes(vm.readFile(sources[j]))),
                    string.concat(name, ": the artifact is stale, run forge build")
                );
            }
            return artifact;
        }
        revert(string.concat(name, ": no 10,000-run artifact in out/, run forge build"));
    }

    /// @dev A contract's creation code: the solc 0.8.39, 10,000-run artifact `forge build` writes, from every source it
    ///      was compiled from as the repository holds it now, and whose code is the build FeePins pins. The metadata alone
    ///      does not bind the code (`bytecode_hash` is "none"): an artifact whose bytecode was swapped is refused here.
    function _artifactCode(string memory file, string memory name, bytes32 pin)
        internal
        view
        returns (bytes memory code)
    {
        code = vm.parseJsonBytes(_tenThousandRunArtifact(file, name), ".bytecode.object");
        require(keccak256(code) == pin, string.concat(name, ": not the build FeePins pins"));
    }

    function _create(bytes memory initCode, string memory failure) internal returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create(0, add(initCode, 0x20), mload(initCode))
        }
        require(deployed != address(0), failure);
    }

    function _proxyCode(address implementation, bytes memory init) internal pure returns (bytes memory) {
        return abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(implementation, init));
    }

    /// @dev The burner and the collector behind their proxies, built against the launch, wired to each other, with the
    ///      roles asked for and a fresh state.
    function _checkFees(Deployed memory d, FeeRoles memory r) internal view {
        StealthBurner b = StealthBurner(payable(d.burner));
        require(
            address(uint160(uint256(vm.load(d.burner, ERC1967_IMPLEMENTATION_SLOT)))) == d.burnerImplementation,
            "deployFees: the burner's proxy points elsewhere"
        );
        require(
            address(b.token()) == d.token && address(b.wbnb()) == WBNB
                && address(b.pair()) == IPancakeV2Factory(PANCAKE_V2_FACTORY).getPair(d.token, WBNB),
            "deployFees: the burner's pair"
        );
        require(
            b.hasRole(b.DEFAULT_ADMIN_ROLE(), r.admin) && b.hasRole(b.UPGRADER_ROLE(), r.upgrader)
                && b.getRoleAdmin(b.UPGRADER_ROLE()) == b.UPGRADER_ROLE() && b.hasRole(b.GUARDIAN_ROLE(), r.guardian)
                && b.hasRole(b.KEEPER_ROLE(), r.keeper),
            "deployFees: the burner's roles"
        );
        require(
            b.getRoleAdmin(b.GUARDIAN_ROLE()) == b.DEFAULT_ADMIN_ROLE()
                && b.getRoleAdmin(b.KEEPER_ROLE()) == b.DEFAULT_ADMIN_ROLE(),
            "deployFees: the burner's role admins"
        );
        require(
            !b.buyingPaused() && b.totalBurned() == 0 && b.lastBuyAt() == 0 && b.windowStart() == 0
                && b.windowSpent() == 0,
            "deployFees: the burner's state"
        );

        FeeCollector c = FeeCollector(payable(d.collector));
        require(
            address(uint160(uint256(vm.load(d.collector, ERC1967_IMPLEMENTATION_SLOT)))) == d.collectorImplementation,
            "deployFees: the collector's proxy points elsewhere"
        );
        require(c.burner() == d.burner, "deployFees: the collector's burner");
        require(
            c.hasRole(c.DEFAULT_ADMIN_ROLE(), r.admin) && c.hasRole(c.UPGRADER_ROLE(), r.upgrader)
                && c.getRoleAdmin(c.UPGRADER_ROLE()) == c.UPGRADER_ROLE(),
            "deployFees: the collector's roles"
        );
        require(c.teamRecipient() == r.team, "deployFees: team recipient");
        require(c.teamOwed() == 0 && c.burnOwed() == 0 && c.totalToBurner() == 0, "deployFees: the collector's state");
    }

    /// @dev The proxy's creation code: the implementation, initialized with the large-exit threshold, the BNB window
    ///      cap, the fee collector and the roles. On BNB Chain the admin and the upgrader control every note, so both
    ///      must be named explicitly; elsewhere (a fork) they default to the deployer.
    function _vaultProxyCode(address impl, address collector, address deployer) internal view returns (bytes memory) {
        address admin = _admin(deployer);
        address upgrader = _upgrader(admin);
        bytes memory init = abi.encodeCall(
            PrivateVault.initialize,
            (
                vm.envOr("LARGE_EXIT_THRESHOLD", uint256(140 ether)),
                vm.envOr("NATIVE_WINDOW_CAP", uint256(700 ether)),
                collector,
                admin,
                upgrader,
                _guardian(deployer),
                vm.envOr("MIN_SHIELD", uint256(DEFAULT_MIN_SHIELD))
            )
        );
        return abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(impl, init));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /// @dev UPGRADER: required on BNB Chain, the admin elsewhere.
    function _upgrader(address admin) internal view returns (address) {
        return block.chainid == BSC ? vm.envAddress("UPGRADER") : vm.envOr("UPGRADER", admin);
    }

    /// @dev The collector's and the burner's roles: ADMIN, UPGRADER, GUARDIAN (required on BNB Chain), KEEPER (required
    ///      on BNB Chain, the deployer elsewhere) and TEAM_RECIPIENT (required).
    function _feeRoles(address deployer) internal view returns (FeeRoles memory r) {
        r.admin = _admin(deployer);
        r.upgrader = _upgrader(r.admin);
        r.guardian = _guardian(deployer);
        r.keeper = block.chainid == BSC ? vm.envAddress("KEEPER") : vm.envOr("KEEPER", deployer);
        r.team = vm.envAddress("TEAM_RECIPIENT");
    }

    /// @dev A `forge script` run without --broadcast: nothing was deployed, so no record is written (the run logs it).
    function _dryRun() internal view returns (bool dry) {
        dry = vm.isContext(VmSafe.ForgeContext.ScriptDryRun);
        if (dry) console2.log("dry run: no record written to deployments/");
    }

    /// @dev GUARDIAN: required on BNB Chain, the deployer elsewhere.
    function _guardian(address deployer) internal view returns (address) {
        return block.chainid == BSC ? vm.envAddress("GUARDIAN") : vm.envOr("GUARDIAN", deployer);
    }

    /// @dev ADMIN: required on BNB Chain, the deployer elsewhere.
    function _admin(address deployer) internal view returns (address) {
        return block.chainid == BSC ? vm.envAddress("ADMIN") : vm.envOr("ADMIN", deployer);
    }

    /// @dev The STEALTH token, which the team launched: TOKEN.
    function _token() internal view virtual returns (address token) {
        token = vm.envOr("TOKEN", address(0));
        require(token != address(0), "set TOKEN to the STEALTH token's address");
    }

    /// @dev The verifier DeployVerifier recorded, or VERIFIER.
    function _verifier() internal view returns (address) {
        address verifier = vm.envOr("VERIFIER", address(0));
        if (verifier != address(0)) return verifier;
        string memory path = _verifierRecordPath();
        require(vm.exists(path), "run DeployVerifier first (or set VERIFIER)");
        return vm.parseJsonAddress(vm.readFile(path), ".verifier");
    }

    function _verifierRecordPath() internal view virtual returns (string memory) {
        return string.concat("deployments/", vm.toString(block.chainid), ".verifier.json");
    }

    function _name() internal view returns (string memory) {
        return vm.envOr("TOKEN_NAME", string("stealth"));
    }

    /// @dev CreateX salt: the deployer's address (only it may use the salt), 0x01 (the chain ID enters the address),
    ///      then 11 bytes from DEPLOY_VERSION and a label.
    function _salt(address deployer, string memory label) internal view returns (bytes32) {
        return bytes32(abi.encodePacked(deployer, bytes1(0x01), bytes11(keccak256(abi.encode(_version(), label)))));
    }

    function _version() internal view returns (string memory) {
        return vm.envOr("DEPLOY_VERSION", string("stealth-v1"));
    }

    /// @dev CreateX's CREATE3 address for a salt guarded with (deployer, chain): the CREATE2 proxy's first CREATE.
    function _predict(address deployer, uint256 chainId, bytes32 salt) internal pure returns (address) {
        bytes32 guarded = keccak256(abi.encode(deployer, chainId, salt));
        address proxy = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(CREATEX), guarded, CREATE3_PROXY_HASH))))
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", proxy, hex"01")))));
    }

    function _create3(bytes32 salt, bytes memory initCode, address expected) internal returns (address deployed) {
        require(expected.code.length == 0, "planned address already used: change DEPLOY_VERSION");
        deployed = CREATEX.deployCreate3(salt, initCode);
        require(deployed == expected, "CREATE3 address mismatch");
    }

    function _write(Deployed memory d, FeeRoles memory r) internal {
        if (_dryRun()) return;
        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "hasher", d.hasher);
        if (d.hasher4 != address(0)) vm.serializeAddress(o, "hasher4", d.hasher4);
        vm.serializeAddress(o, "verifier", d.verifier);
        vm.serializeAddress(o, "entryPoint", ENTRY_POINT);
        vm.serializeAddress(o, "flapPortal", FLAP_PORTAL);
        vm.serializeAddress(o, "wbnb", WBNB);
        vm.serializeAddress(o, "token", d.token);
        vm.serializeAddress(o, "pair", IPancakeV2Factory(PANCAKE_V2_FACTORY).getPair(d.token, WBNB));
        vm.serializeAddress(o, "collector", d.collector);
        vm.serializeAddress(o, "collectorImplementation", d.collectorImplementation);
        vm.serializeAddress(o, "stealthBurner", d.burner);
        vm.serializeAddress(o, "stealthBurnerImplementation", d.burnerImplementation);
        vm.serializeAddress(o, "teamRecipient", r.team);
        vm.serializeAddress(o, "keeper", r.keeper);
        vm.serializeAddress(o, "implementation", d.implementation);
        string memory json = vm.serializeAddress(o, "vault", d.vault);
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        vm.writeJson(json, path);
        console2.log("deployment written to", path);
    }
}
