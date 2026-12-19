// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {VerifyTerminal} from "../../script/VerifyTerminal.s.sol";

/// @dev Exposes VerifyTerminal's vault check. Kept apart from every file that imports the vault, so VerifyTerminal stays
///      in the default 10,000-run profile, as `forge script` builds it (see VerifyTerminalProfile.t.sol).
contract VerifyTerminalLibraryHarness is VerifyTerminal {
    function checkVault(string memory record, address router) external view {
        _checkVault(record, router);
    }
}
