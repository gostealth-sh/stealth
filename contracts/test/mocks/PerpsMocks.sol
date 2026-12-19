// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @dev Stands in for Relay's depository, and for a hostile target: it takes BNB, keeps a share and returns the rest
///      (or more than it took), by a plain transfer, which the bridge refuses during the call, or forced with
///      SELFDESTRUCT, which reaches the bridge without its `receive`. It can fail, and can call back into its caller
///      first.
contract MockRelay {
    /// @dev The share of a deposit kept, in basis points; the rest goes back to the caller.
    uint256 public keepBps = 10_000;
    /// @dev BNB sent back on top of what was not kept, out of this contract's own balance.
    uint256 public payBackExtra;
    /// @dev Whether what goes back is forced onto the caller (SELFDESTRUCT) rather than sent to it.
    bool public forced;
    bool public failing;
    /// @dev Called on the caller before the deposit, when set.
    bytes public reentry;
    bool public reentered;
    bytes public reentryError;

    uint256 public deposited;
    /// @dev The value of the last deposit.
    uint256 public lastValue;

    receive() external payable {}

    function setKeepBps(uint256 bps) external {
        keepBps = bps;
    }

    function setPayBackExtra(uint256 extra) external {
        payBackExtra = extra;
    }

    function setForced(bool f) external {
        forced = f;
    }

    function setFailing(bool f) external {
        failing = f;
    }

    function setReentry(bytes calldata data) external {
        reentry = data;
    }

    function depositNative(bytes32) external payable {
        require(!failing, "relay: failed");
        _reenter();
        lastValue = msg.value;
        uint256 kept = msg.value * keepBps / 10_000;
        deposited += kept;
        uint256 back = msg.value - kept + payBackExtra;
        if (back == 0) return;
        if (forced) {
            new ForceSend{value: back}(payable(msg.sender));
        } else {
            (bool ok,) = msg.sender.call{value: back}("");
            require(ok, "relay: pay back");
        }
    }

    function _reenter() internal {
        if (reentry.length == 0) return;
        (bool ok, bytes memory reason) = msg.sender.call(reentry);
        reentered = ok;
        reentryError = reason;
    }
}

/// @dev Sends its value to `to` without calling it: SELFDESTRUCT in the constructor still moves the balance (EIP-6780).
contract ForceSend {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// @dev A caller that refuses BNB, or that tries to call `target` with `payload` when paid and records whether it could.
contract HostileCaller {
    address public target;
    bytes public payload;
    bool public refusing;
    bool public tried;
    bool public succeeded;
    bytes public error_;

    function arm(address target_, bytes calldata payload_) external {
        target = target_;
        payload = payload_;
    }

    function setRefusing(bool r) external {
        refusing = r;
    }

    function call(address to, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = to.call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }

    receive() external payable {
        require(!refusing, "no BNB");
        if (target == address(0) || tried) return;
        tried = true;
        (bool ok, bytes memory reason) = target.call(payload);
        succeeded = ok;
        error_ = reason;
        // Reverting with the reentry's own error makes the payment, and so the whole call, fail.
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(reason, 32), mload(reason))
            }
        }
    }
}
