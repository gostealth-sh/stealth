// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";

/// @notice Pins the vault's storage layout: every variable's label, slot, offset and type, and the members of the
///         structs kept in storage. An upgrade may only append, so a change here must add variables after the last one
///         (and members after a struct's last one), never move one. Read from the compiler's storage layout in the build
///         artifact (foundry.toml asks for it with `extra_output`).
///         It also pins SwapLib's transient slot to the formula its comment gives.
contract VaultStorageLayoutTest is Test {
    string artifact;

    function setUp() public {
        artifact = vm.readFile("out/PrivateVault.sol/PrivateVault.json");
    }

    function _entry(uint256 i) internal pure returns (string memory) {
        return string.concat(".storageLayout.storage[", vm.toString(i), "]");
    }

    function _count(string memory json) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, _entry(n))) ++n;
    }

    /// @dev A type id without its AST number, which differs between two compilations of the same struct.
    function _type(string memory json, string memory key) internal pure returns (string memory t) {
        t = vm.parseJsonString(json, key);
        string[] memory parts = vm.split(t, ")");
        if (parts.length > 1 && vm.contains(t, "t_struct(")) {
            // t_struct(Exit)12345_storage or mapping(..., t_struct(Exit)12345_storage): keep the struct name.
            t = string.concat(parts[0], ")", "_struct");
        }
    }

    /// @notice Every variable where it is, in order: the tree (one struct, MerkleTreeLib.Tree, in the slots its variables
    ///         had when they were declared one by one) and the EIP-712 fallbacks from the parents, then the vault's own
    ///         state, with the swap state, then the window of BNB exits (appended after it) last.
    function test_variablesStayWhereTheyAre() public view {
        string[19] memory labels = [
            "_tree",
            "_nameFallback",
            "_versionFallback",
            "totalBacking",
            "pendingExitTotal",
            "feesAccrued",
            "largeExitThreshold",
            "feeCollector",
            "entriesPaused",
            "minShield",
            "exits",
            "nullifierSpent",
            "keysOf",
            "registerNonces",
            "tokenConfig",
            "tokenBook",
            "tokenFeeRecipient",
            "_swap",
            "nativeWindow"
        ];
        uint256[19] memory slots = [uint256(0), 52, 53, 54, 55, 56, 57, 58, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 72];
        uint256[19] memory offsets = [uint256(0), 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        string[19] memory types = [
            "t_struct(Tree)_struct",
            "t_string_storage",
            "t_string_storage",
            "t_uint256",
            "t_uint256",
            "t_uint256",
            "t_uint256",
            "t_address",
            "t_bool",
            "t_uint256",
            "t_mapping(t_uint256,t_struct(Exit)_struct",
            "t_mapping(t_uint256,t_bool)",
            "t_mapping(t_address,t_struct(Keys)_struct",
            "t_mapping(t_address,t_uint256)",
            "t_mapping(t_address,t_struct(TokenConfig)_struct",
            "t_mapping(t_address,t_struct(TokenBook)_struct",
            "t_address",
            "t_struct(State)_struct",
            "t_struct(NativeWindow)_struct"
        ];
        assertEq(_count(artifact), labels.length, "variables");
        for (uint256 i; i < labels.length; ++i) {
            string memory e = _entry(i);
            assertEq(vm.parseJsonString(artifact, string.concat(e, ".label")), labels[i]);
            assertEq(vm.parseUint(vm.parseJsonString(artifact, string.concat(e, ".slot"))), slots[i], labels[i]);
            assertEq(vm.parseJsonUint(artifact, string.concat(e, ".offset")), offsets[i], labels[i]);
            assertEq(_type(artifact, string.concat(e, ".type")), types[i], labels[i]);
        }
    }

    /// @notice The tree: the empty subtrees' old slots (a gap since they became constants), the filled subtrees, the root, the next index and the tree number
    ///         packed in one slot, then the two root mappings; 52 slots from slot 0, as when they were separate variables.
    function test_treeLayout() public view {
        string[7] memory labels =
            ["zerosGap", "filledSubtrees", "root", "nextLeafIndex", "treeNumber", "isFinalRoot", "rootReplacedAt"];
        uint256[7] memory slots = [uint256(0), 24, 48, 49, 49, 50, 51];
        uint256[7] memory offsets = [uint256(0), 0, 0, 0, 4, 0, 0];
        string[] memory l = new string[](7);
        uint256[] memory sl = new uint256[](7);
        uint256[] memory o = new uint256[](7);
        for (uint256 i; i < 7; ++i) {
            (l[i], sl[i], o[i]) = (labels[i], slots[i], offsets[i]);
        }
        _assertMembers(_valueType("_tree", false), "1664", l, sl, o);
    }

    /// @notice The swap state sits as the plain variables the design names would: router and paused share slot 0, and
    ///         the gas fee's ceiling comes last. Buys have no window, so the state keeps none.
    function test_swapStateLayout() public view {
        string[6] memory labels = ["router", "paused", "maxSwapIn", "pendingTotal", "swaps", "maxGasFee"];
        uint256[6] memory slots = [uint256(0), 0, 1, 2, 3, 4];
        uint256[6] memory offsets = [uint256(0), 20, 0, 0, 0, 0];
        _assertMembers(_valueType("_swap", false), "160", _dyn(labels), _dyn(slots), _dyn(offsets));
    }

    /// @notice A token's book: five words, then `pendingSwaps`.
    function test_tokenBookLayout() public view {
        string[6] memory labels = ["backing", "pendingExits", "feesAccrued", "windowStart", "windowOut", "pendingSwaps"];
        uint256[6] memory slots = [uint256(0), 1, 2, 3, 4, 5];
        uint256[6] memory offsets = [uint256(0), 0, 0, 0, 0, 0];
        _assertMembers(_valueType("tokenBook", true), "192", _dyn(labels), _dyn(slots), _dyn(offsets));
    }

    /// @notice A token's configuration: the two flags packed in the first slot, then the two limits and the minimum
    ///         shield.
    function test_tokenConfigLayout() public view {
        string[5] memory labels = ["listed", "entriesPaused", "largeExitThreshold", "windowCap", "minShield"];
        uint256[5] memory slots = [uint256(0), 0, 1, 2, 3];
        uint256[5] memory offsets = [uint256(0), 1, 0, 0, 0];
        _assertMembers(_valueType("tokenConfig", true), "128", _dyn(labels), _dyn(slots), _dyn(offsets));
    }

    /// @notice An exit: amount, payableAt and stoppedUntil packed in the first slot, the recipient in the second, the asset
    ///         alone in the third.
    function test_exitLayout() public view {
        string[5] memory labels = ["amount", "payableAt", "stoppedUntil", "recipient", "asset"];
        uint256[5] memory slots = [uint256(0), 0, 0, 1, 2];
        uint256[5] memory offsets = [uint256(0), 16, 24, 0, 0];
        _assertMembers(_valueType("exits", true), "96", _dyn(labels), _dyn(slots), _dyn(offsets));
    }

    /// @notice SwapLib's transient flag is `keccak256("stealth.vault.settling") - 1`, as its comment says.
    function test_settlingSlotIsItsFormula() public view {
        bytes32 slot = bytes32(uint256(keccak256("stealth.vault.settling")) - 1);
        assertEq(slot, 0x92a2cab68e72f1cb5fd4c8f0efb14ccb46014e2686528bcd27f2ff90c5d16a49);
        string memory source = vm.readFile("src/libraries/SwapLib.sol");
        assertTrue(
            vm.contains(source, string.concat("bytes32 private constant SETTLING_SLOT = ", vm.toString(slot), ";")),
            "SwapLib's SETTLING_SLOT is not its formula"
        );
    }

    function _assertMembers(
        string memory t,
        string memory numberOfBytes,
        string[] memory labels,
        uint256[] memory slots,
        uint256[] memory offsets
    ) internal view {
        assertEq(vm.parseJsonString(artifact, string.concat(t, ".numberOfBytes")), numberOfBytes, "size");
        assertFalse(
            vm.keyExistsJson(artifact, string.concat(t, ".members[", vm.toString(labels.length), "]")), "members"
        );
        for (uint256 i; i < labels.length; ++i) {
            string memory m = string.concat(t, ".members[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(artifact, string.concat(m, ".label")), labels[i]);
            assertEq(vm.parseUint(vm.parseJsonString(artifact, string.concat(m, ".slot"))), slots[i], labels[i]);
            assertEq(vm.parseJsonUint(artifact, string.concat(m, ".offset")), offsets[i], labels[i]);
        }
    }

    /// @dev The key in the artifact's `types` of a variable's struct: the variable's type, or a mapping's value type.
    function _valueType(string memory label, bool isMapping) internal view returns (string memory) {
        uint256 n = _count(artifact);
        for (uint256 i; i < n; ++i) {
            string memory e = _entry(i);
            if (keccak256(bytes(vm.parseJsonString(artifact, string.concat(e, ".label")))) == keccak256(bytes(label))) {
                string memory t = vm.parseJsonString(artifact, string.concat(e, ".type"));
                if (isMapping) {
                    t = vm.parseJsonString(artifact, string.concat(".storageLayout.types['", t, "'].value"));
                }
                return string.concat(".storageLayout.types['", t, "']");
            }
        }
        revert("no such variable");
    }

    function _dyn(string[6] memory a) internal pure returns (string[] memory r) {
        r = new string[](6);
        for (uint256 i; i < 6; ++i) {
            r[i] = a[i];
        }
    }

    function _dyn(uint256[6] memory a) internal pure returns (uint256[] memory r) {
        r = new uint256[](6);
        for (uint256 i; i < 6; ++i) {
            r[i] = a[i];
        }
    }

    function _dyn(string[4] memory a) internal pure returns (string[] memory r) {
        r = new string[](4);
        for (uint256 i; i < 4; ++i) {
            r[i] = a[i];
        }
    }

    function _dyn(uint256[4] memory a) internal pure returns (uint256[] memory r) {
        r = new uint256[](4);
        for (uint256 i; i < 4; ++i) {
            r[i] = a[i];
        }
    }

    function _dyn(string[5] memory a) internal pure returns (string[] memory r) {
        r = new string[](5);
        for (uint256 i; i < 5; ++i) {
            r[i] = a[i];
        }
    }

    function _dyn(uint256[5] memory a) internal pure returns (uint256[] memory r) {
        r = new uint256[](5);
        for (uint256 i; i < 5; ++i) {
            r[i] = a[i];
        }
    }
}
