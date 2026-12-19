// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

import {FlapPoolState} from "../../src/interfaces/IFlap.sol";

/// @dev Wrapped BNB, as WETH9.
contract MockWBNB is ERC20 {
    constructor() ERC20("Wrapped BNB", "WBNB") {}

    function deposit() external payable {
        _mint(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external {
        _burn(msg.sender, amount);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "WBNB: send failed");
    }
}

/// @dev A Flap Tax Token V3 as far as stealth sees it: a pool state, a main pool, a quote token, and a tax on transfers
///      out of (buy) or into (sell) the main pool, kept at the token's own address. `chargedBuyTax` lets a test make the
///      token take another tax than the one it reports.
contract MockFlapToken is ERC20 {
    FlapPoolState public state;
    address public mainPool;
    address public quoteToken;
    uint16 public buyTaxRate;
    uint16 public sellTaxRate;
    uint16 public chargedBuyTax;
    address public reenterTarget;
    bytes public reenterData;

    constructor(address quote) ERC20("stealth", "STEALTH") {
        quoteToken = quote;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setState(FlapPoolState s) external {
        state = s;
    }

    function setMainPool(address p) external {
        mainPool = p;
    }

    function setQuoteToken(address q) external {
        quoteToken = q;
    }

    function setTax(uint16 buy, uint16 sell) external {
        buyTaxRate = buy;
        sellTaxRate = sell;
        chargedBuyTax = buy;
    }

    function setChargedBuyTax(uint16 charged) external {
        chargedBuyTax = charged;
    }

    /// @dev On the next transfer out of the main pool, calls `target` with `data` first.
    function setReenter(address target, bytes calldata data) external {
        reenterTarget = target;
        reenterData = data;
    }

    function pools(address p) external view returns (bool) {
        return p == mainPool;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (state == FlapPoolState.BondingCurve && mainPool != address(0)) {
            require(from != mainPool && to != mainPool, "Transfers to/from pools are restricted in BondingCurve state");
        }
        bool taxed = state == FlapPoolState.TaxEnforcedAntiFarmer || state == FlapPoolState.TaxEnforced;
        if (taxed && from == mainPool && from != address(0)) {
            if (reenterTarget != address(0)) {
                address t = reenterTarget;
                reenterTarget = address(0);
                (bool ok, bytes memory ret) = t.call(reenterData);
                if (!ok) {
                    assembly ("memory-safe") {
                        revert(add(ret, 32), mload(ret))
                    }
                }
            }
            uint256 tax = value * chargedBuyTax / 10_000;
            super._update(from, address(this), tax);
            value -= tax;
        } else if (taxed && to == mainPool && from != address(0)) {
            uint256 tax = value * sellTaxRate / 10_000;
            super._update(from, address(this), tax);
            value -= tax;
        }
        super._update(from, to, value);
    }
}

/// @dev PancakeSwap V2's pair, as far as a swap goes: constant product with a 0.25% fee on what comes in.
contract MockPancakePair {
    address public immutable factory;
    address public token0;
    address public token1;
    uint112 private _reserve0;
    uint112 private _reserve1;

    constructor(address a, address b) {
        factory = msg.sender;
        (token0, token1) = a < b ? (a, b) : (b, a);
    }

    function getReserves() external view returns (uint112, uint112, uint32) {
        return (_reserve0, _reserve1, uint32(block.timestamp));
    }

    function sync() public {
        _reserve0 = uint112(ERC20(token0).balanceOf(address(this)));
        _reserve1 = uint112(ERC20(token1).balanceOf(address(this)));
    }

    function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata) external {
        require(amount0Out > 0 || amount1Out > 0, "Pancake: INSUFFICIENT_OUTPUT_AMOUNT");
        require(amount0Out < _reserve0 && amount1Out < _reserve1, "Pancake: INSUFFICIENT_LIQUIDITY");
        if (amount0Out > 0) ERC20(token0).transfer(to, amount0Out);
        if (amount1Out > 0) ERC20(token1).transfer(to, amount1Out);
        uint256 b0 = ERC20(token0).balanceOf(address(this));
        uint256 b1 = ERC20(token1).balanceOf(address(this));
        uint256 in0 = b0 > _reserve0 - amount0Out ? b0 - (_reserve0 - amount0Out) : 0;
        uint256 in1 = b1 > _reserve1 - amount1Out ? b1 - (_reserve1 - amount1Out) : 0;
        require(in0 > 0 || in1 > 0, "Pancake: INSUFFICIENT_INPUT_AMOUNT");
        uint256 adj0 = b0 * 10_000 - in0 * 25;
        uint256 adj1 = b1 * 10_000 - in1 * 25;
        require(Math.mulDiv(adj0, adj1, 1) >= uint256(_reserve0) * uint256(_reserve1) * 10_000 ** 2, "Pancake: K");
        sync();
    }
}

contract MockPancakeFactory {
    mapping(address => mapping(address => address)) public getPair;

    function createPair(address a, address b) external returns (address p) {
        p = address(new MockPancakePair(a, b));
        getPair[a][b] = p;
        getPair[b][a] = p;
    }

    /// @dev Names `p` as the pair of `a` and `b`, whatever made it.
    function setPair(address a, address b, address p) external {
        getPair[a][b] = p;
        getPair[b][a] = p;
    }
}
