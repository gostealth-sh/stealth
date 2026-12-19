// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @dev A plain ERC-20 anyone can mint.
contract MockERC20 is ERC20 {
    constructor() ERC20("Mock", "MOCK") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @dev Burns 1% of every transfer between two accounts: the receiver gets less than the amount sent.
contract FeeOnTransferToken is MockERC20 {
    function _update(address from, address to, uint256 value) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = value / 100;
            super._update(from, address(0), fee);
            value -= fee;
        }
        super._update(from, to, value);
    }
}

/// @dev An issuer's blocklist: a blocked account can neither send nor receive. Blocking the vault freezes its payouts.
contract BlocklistToken is MockERC20 {
    mapping(address => bool) public blocked;

    error Blocked(address account);

    function setBlocked(address account, bool blocked_) external {
        blocked[account] = blocked_;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (blocked[from]) revert Blocked(from);
        if (blocked[to]) revert Blocked(to);
        super._update(from, to, value);
    }
}

/// @dev Returns false instead of reverting when told to fail.
contract FalseReturningToken is MockERC20 {
    bool public failing;

    function setFailing(bool failing_) external {
        failing = failing_;
    }

    function transfer(address to, uint256 value) public override returns (bool) {
        if (failing) return false;
        return super.transfer(to, value);
    }
}

/// @dev Burns every bit of gas it is given on a transfer, when told to.
contract GasBurningToken is MockERC20 {
    bool public burning;

    function setBurning(bool burning_) external {
        burning = burning_;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (burning) {
            while (true) {}
        }
        super._update(from, to, value);
    }
}

/// @dev Calls back into `target` on every transfer, as a token with hooks would, and swallows what it answers.
contract ReenteringToken is MockERC20 {
    address public target;
    bytes public payload;
    uint256 public attempts;
    uint256 public succeeded;

    function arm(address target_, bytes calldata payload_) external {
        target = target_;
        payload = payload_;
    }

    function _update(address from, address to, uint256 value) internal override {
        super._update(from, to, value);
        if (target == address(0) || from == address(0)) return;
        ++attempts;
        (bool ok,) = target.call(payload);
        if (ok) ++succeeded;
    }
}

/// @dev Once minted to, reports `told` more than one holder really has, as a token with a broken or malicious balance would.
contract LyingToken is MockERC20 {
    address public liar;
    uint256 public told;
    bool internal minted;

    function lieAbout(address holder, uint256 amount) external {
        liar = holder;
        told = amount;
    }

    function _update(address from, address to, uint256 value) internal override {
        super._update(from, to, value);
        if (from == address(0)) minted = true;
    }

    function balanceOf(address account) public view override returns (uint256) {
        return account == liar && minted ? super.balanceOf(account) + told : super.balanceOf(account);
    }
}
