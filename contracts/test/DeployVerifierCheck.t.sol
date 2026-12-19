// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Test} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {
    HonkVerifier,
    ZKTranscriptLib,
    ZKTranscript,
    Honk,
    Fr,
    FrLib,
    VK_HASH,
    LOG_N,
    NUMBER_OF_PUBLIC_INPUTS
} from "../src/verifier/TransactVerifier.sol";

/// Exposes the verifier checks Deploy.run() applies to the verifier address it is given (VERIFIER or the
/// deployments record).
contract DeployHarness is Deploy {
    function checkSource() external view {
        _checkVerifierSource();
    }

    function checkVerifier(address verifier) external returns (VerifierLibraries memory) {
        return _checkVerifier(verifier);
    }

    /// No DeployVerifier record: a local deploy's deployments/31337.verifier.json (gitignored) names libraries of its own
    /// chain, which the verifiers deployed here are not linked to.
    function _verifierRecordPath() internal pure override returns (string memory) {
        return "deployments/none.verifier.json";
    }
}

/// Holds the fixture's public inputs, so that a library running by delegatecall can read them.
contract HonestInputs {
    bytes32[] internal stored;

    constructor(bytes32[] memory inputs) {
        stored = inputs;
    }

    function get() external view returns (bytes32[] memory) {
        return stored;
    }
}

/// A drop-in for ZKTranscriptLib: it replaces the public inputs it is handed with the fixture's, then runs the
/// real library. The transcript (eta, beta, gamma, every later challenge) is then the fixture's, whatever the
/// caller claims.
contract EvilTranscriptLib {
    address internal immutable real;
    HonestInputs internal immutable honest;

    constructor(address real_, HonestInputs honest_) {
        real = real_;
        honest = honest_;
    }

    fallback() external {
        bytes memory data = msg.data;
        bytes32[] memory h = honest.get();
        uint256 n = data.length;
        for (uint256 i; i < h.length; ++i) {
            bytes32 w = h[i];
            uint256 at = n - 32 * (h.length - i);
            assembly {
                mstore(add(add(data, 32), at), w)
            }
        }
        (bool ok, bytes memory ret) = real.delegatecall(data);
        assembly {
            if iszero(ok) { revert(add(ret, 32), mload(ret)) }
            return(add(ret, 32), mload(ret))
        }
    }
}

/// Reads beta and gamma of the honest transcript.
contract TranscriptProbe {
    function betaGamma(bytes calldata proof, bytes32[] calldata inputs) external pure returns (uint256, uint256) {
        Honk.ZKProof memory p = ZKTranscriptLib.loadProof(proof, LOG_N);
        ZKTranscript memory t = ZKTranscriptLib.generateTranscript(p, inputs, VK_HASH, NUMBER_OF_PUBLIC_INPUTS, LOG_N);
        return (Fr.unwrap(t.relationParameters.beta), Fr.unwrap(t.relationParameters.gamma));
    }
}

/// @notice Deploy._checkVerifier(addr), which Deploy.run() applies to the verifier it wires the vault to, refuses anything
///         but this repository's 10,000-run HonkVerifier linked to this repository's libraries. It used to check only
///         the code's size and that the fixture proof verifies (security review of 2026-12-03, R2): a contract that
///         accepts every proof, padded to the verifier's size, and the genuine verifier relinked to a tampered
///         ZKTranscriptLib, both passed.
contract DeployVerifierCheckTest is Test {
    uint256 constant P = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant SEPARATOR = 1 << 28;
    uint256 constant OFFSET = 5;
    uint256 constant EXIT_SHARES = 8;
    uint256 constant EXT_DATA_HASH = 11;
    // Offset of the ZKTranscriptLib link in HonkVerifier's runtime code (out/TransactVerifier.sol/HonkVerifier.json,
    // .deployedBytecode.linkReferences).
    uint256 constant TRANSCRIPT_LINK = 417;

    DeployHarness harness;
    HonkVerifier genuine;
    bytes proof;
    bytes32[] inputs;

    /// Deploys the 10,000-run artifact Deploy checks against (out/TransactVerifier.sol/HonkVerifier.json), linked to
    /// freshly deployed ZKTranscriptLib and RelationsLib, as forge script does for DeployVerifier.
    function _deployGenuine() internal returns (HonkVerifier v) {
        address zk = _deployArtifact("out/TransactVerifier.sol/ZKTranscriptLib.json");
        address rel = _deployArtifact("out/TransactVerifier.sol/RelationsLib.json");
        string memory artifact = vm.readFile("out/TransactVerifier.sol/HonkVerifier.json");
        string memory obj = vm.parseJsonString(artifact, ".bytecode.object");
        obj = vm.replace(obj, "__$bf4e956d7c28e31909bcc5b9e2d1ff90f4$__", _hex20(zk));
        obj = vm.replace(obj, "__$6623e2452d909d0d78eacc6769c6e99ae3$__", _hex20(rel));
        bytes memory init = vm.parseBytes(obj);
        assembly {
            v := create(0, add(init, 32), mload(init))
        }
        require(address(v) != address(0), "deploy");
    }

    function _deployArtifact(string memory path) internal returns (address a) {
        bytes memory init = vm.parseBytes(vm.parseJsonString(vm.readFile(path), ".bytecode.object"));
        assembly {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "deploy lib");
    }

    function _hex20(address a) internal pure returns (string memory s) {
        bytes memory full = bytes(vm.toString(a));
        bytes memory out = new bytes(40);
        for (uint256 i; i < 40; ++i) {
            out[i] = full[i + 2];
        }
        s = vm.toLowercase(string(out));
    }

    function setUp() public {
        harness = new DeployHarness();
        genuine = _deployGenuine();
        proof = vm.readFileBinary("test/fixtures/transact.proof");
        bytes memory raw = vm.readFileBinary("test/fixtures/transact.public_inputs");
        for (uint256 i; i < raw.length / 32; ++i) {
            bytes32 word;
            assembly {
                word := mload(add(add(raw, 32), mul(i, 32)))
            }
            inputs.push(word);
        }
    }

    /// The genuine verifier passes the deploy checks, which name the libraries it is linked to.
    function test_genuineVerifierPassesDeployChecks() public {
        Deploy.VerifierLibraries memory libs = harness.checkVerifier(address(genuine));
        bytes memory code = address(genuine).code;
        address transcript;
        assembly {
            transcript := shr(96, mload(add(add(code, 32), TRANSCRIPT_LINK)))
        }
        assertEq(libs.transcript, transcript);
        assertGt(libs.relations.code.length, 0);
    }

    /// A library with other code than the repository's, at the address the verifier links: refused.
    function test_deployRefusesTamperedLibraryCode() public {
        bytes memory code = address(genuine).code;
        address transcript;
        assembly {
            transcript := shr(96, mload(add(add(code, 32), TRANSCRIPT_LINK)))
        }
        bytes memory lib = transcript.code;
        lib[lib.length - 1] = bytes1(uint8(lib[lib.length - 1]) ^ 1);
        vm.etch(transcript, lib);
        vm.expectRevert(bytes("verifier: its ZKTranscriptLib is not this repository's"));
        harness.checkVerifier(address(genuine));
    }

    /// The genuine verifier's code with one byte changed, at its size: refused.
    function test_deployRefusesChangedVerifierCode() public {
        bytes memory code = address(genuine).code;
        code[code.length - 1] = bytes1(uint8(code[code.length - 1]) ^ 1);
        address changed = makeAddr("changed-verifier");
        vm.etch(changed, code);
        vm.expectRevert(bytes("verifier: its code is not this repository's HonkVerifier linked to its libraries"));
        harness.checkVerifier(changed);
    }

    /// A contract that accepts every proof, padded to the verifier's size: refused.
    function test_deployRefusesAcceptAllContract() public {
        string memory artifact = vm.readFile("out/TransactVerifier.sol/HonkVerifier.json");
        uint256 size = (bytes(vm.parseJsonString(artifact, ".deployedBytecode.object")).length - 2) / 2;
        bytes memory code = new bytes(size);
        bytes memory body = hex"600160005260206000f3"; // mstore(0, 1); return(0, 32)
        for (uint256 i; i < body.length; ++i) {
            code[i] = body[i];
        }
        address fake = makeAddr("fake-verifier");
        vm.etch(fake, code);

        bytes32[] memory forged = _copy();
        forged[EXIT_SHARES] = bytes32(uint256(forged[EXIT_SHARES]) * 1000);
        assertTrue(HonkVerifier(fake).verify(hex"00", forged), "precondition: it accepts anything");

        vm.expectRevert(bytes("verifier: its ZKTranscriptLib is not this repository's"));
        harness.checkVerifier(fake);
    }

    /// The genuine HonkVerifier code, linked to a different ZKTranscriptLib, accepts the fixture proof for public
    /// inputs the circuit never proved (an exit 1000x the proved one): refused.
    function test_deployRefusesRelinkedVerifier() public {
        bytes memory code = address(genuine).code;
        address realLib;
        assembly {
            realLib := shr(96, mload(add(add(code, 32), TRANSCRIPT_LINK)))
        }
        assertGt(realLib.code.length, 0, "link offset");

        EvilTranscriptLib evil = new EvilTranscriptLib(realLib, new HonestInputs(inputs));
        bytes20 evilBytes = bytes20(address(evil));
        for (uint256 i; i < 20; ++i) {
            code[TRANSCRIPT_LINK + i] = evilBytes[i];
        }
        address relinked = makeAddr("relinked-verifier");
        vm.etch(relinked, code);
        assertEq(relinked.code.length, address(genuine).code.length);

        // A false statement: the exit amount multiplied by 1000, with ext_data_hash chosen so that the public
        // input delta, the only other place the inputs enter, is unchanged.
        bytes32[] memory forged = _forge();
        assertTrue(uint256(forged[EXIT_SHARES]) != uint256(inputs[EXIT_SHARES]));
        assertFalse(_accepts(address(genuine), forged), "genuine verifier must reject");
        assertTrue(HonkVerifier(relinked).verify(proof, forged), "precondition: relinked verifier accepts it");
        // The source checks Deploy.run() applies first pass too: they read the repository, not the address.
        harness.checkSource();

        vm.expectRevert(bytes("verifier: its ZKTranscriptLib is not this repository's"));
        harness.checkVerifier(relinked);
    }

    function _forge() internal returns (bytes32[] memory forged) {
        (uint256 beta, uint256 gamma) = new TranscriptProbe().betaGamma(proof, inputs);
        forged = _copy();
        uint256 a = EXIT_SHARES;
        uint256 b = EXT_DATA_HASH;
        uint256 xa = uint256(inputs[a]);
        uint256 xb = uint256(inputs[b]);
        uint256 xa2 = xa * 1000;
        uint256 na = addmod(gamma, mulmod(beta, SEPARATOR + OFFSET + a, P), P);
        uint256 da = addmod(gamma, P - mulmod(beta, OFFSET + 1 + a, P), P);
        uint256 nb = addmod(gamma, mulmod(beta, SEPARATOR + OFFSET + b, P), P);
        uint256 db = addmod(gamma, P - mulmod(beta, OFFSET + 1 + b, P), P);
        // K = (na+xa)(nb+xb) / ((da+xa)(db+xb)); R = K (da+xa2)/(na+xa2); xb2 = (R db - nb) / (1 - R).
        uint256 k = mulmod(
            mulmod(addmod(na, xa, P), addmod(nb, xb, P), P), _inv(mulmod(addmod(da, xa, P), addmod(db, xb, P), P)), P
        );
        uint256 r = mulmod(mulmod(k, addmod(da, xa2, P), P), _inv(addmod(na, xa2, P)), P);
        uint256 xb2 = mulmod(addmod(mulmod(r, db, P), P - nb, P), _inv(addmod(1, P - r, P)), P);
        forged[a] = bytes32(xa2);
        forged[b] = bytes32(xb2);
    }

    function _inv(uint256 x) internal view returns (uint256) {
        return Fr.unwrap(FrLib.invert(Fr.wrap(x)));
    }

    function _copy() internal view returns (bytes32[] memory out) {
        out = new bytes32[](inputs.length);
        for (uint256 i; i < inputs.length; ++i) {
            out[i] = inputs[i];
        }
    }

    function _accepts(address verifier, bytes32[] memory publicInputs) internal view returns (bool) {
        try HonkVerifier(verifier).verify(proof, publicInputs) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
