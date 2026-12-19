// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IVerifier} from "../../src/interfaces/IVerifier.sol";

contract MockVerifier is IVerifier {
    bool public result = true;

    function setResult(bool result_) external {
        result = result_;
    }

    function verify(bytes calldata, bytes32[] calldata) external view returns (bool) {
        return result;
    }
}

/// @dev Reverts with the public inputs it receives, so a test can check their order.
contract RecordingVerifier is IVerifier {
    error Inputs(bytes32[] inputs);

    function verify(bytes calldata, bytes32[] calldata publicInputs) external pure returns (bool) {
        revert Inputs(publicInputs);
    }
}
