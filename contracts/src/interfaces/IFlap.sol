// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @dev Flap's launchpad on BNB Chain (docs/bnb/flap.md), only what stealth reads or calls. Every STEALTH launch is a
///      Tax Token V3: an EIP-1167 clone of Flap's implementation, created by the Portal, trading on the Portal's bonding
///      curve until it migrates to a PancakeSwap V2 pair against WBNB.

/// @dev FlapTaxTokenV3's pool states, in the token's own order.
enum FlapPoolState {
    BondingCurve, // on the Portal's curve: transfers to or from its pools revert
    Migrating, // being listed on the DEX: no tax
    TaxEnforcedAntiFarmer, // listed: tax on transfers from or to any of its pools
    TaxEnforced, // listed: tax on transfers from or to its main pool
    TaxFree // listed: no tax
}

interface IFlapTaxTokenV3 {
    function state() external view returns (FlapPoolState);
    /// @dev The PancakeSwap V2 pair against `quoteToken`, the first of its pools.
    function mainPool() external view returns (address);
    function pools(address pool) external view returns (bool);
    function quoteToken() external view returns (address);
    function v2Router() external view returns (address);
    function taxProcessor() external view returns (address);
    function dividendContract() external view returns (address);
    /// @dev Basis points of a buy (a transfer out of a pool) kept as tax; 0 once tax-free.
    function buyTaxRate() external view returns (uint16);
    /// @dev Basis points of a sell (a transfer into a pool) kept as tax; 0 once tax-free.
    function sellTaxRate() external view returns (uint16);
    function owner() external view returns (address);
}

/// @dev The token's tax processor: an EIP-1167 clone owned by the Portal. It sells the tax and pays `marketAddress`
///      its share in native BNB.
interface IFlapTaxProcessor {
    struct FeeConfig {
        uint16 marketBps;
        uint16 deflationBps;
        uint16 lpBps;
        uint16 dividendBps;
        uint16 feeRate;
        bool isWeth;
    }

    /// @dev How the market share is split among up to four wallets, each with its share in basis points. The first
    ///      wallet is `marketAddress()`. Set by the Portal from the launch's parameters (read on chain 56, 2026-12-15).
    struct WalletConfig {
        address wallet0;
        uint16 bps0;
        address wallet1;
        uint16 bps1;
        address wallet2;
        uint16 bps2;
        address wallet3;
        uint16 bps3;
    }

    function taxToken() external view returns (address);
    function quoteToken() external view returns (address);
    function marketAddress() external view returns (address);
    function commissionReceiver() external view returns (address);
    function feeConfig() external view returns (FeeConfig memory);
    function getWalletConfig() external view returns (WalletConfig memory);
    function owner() external view returns (address);
}

/// @dev The Portal's record of a token (`getTokenV8Safe`), field for field.
struct FlapTokenState {
    uint8 status; // 1 = on the curve (Tradable), 4 = on the DEX
    uint256 reserve;
    uint256 circulatingSupply;
    uint256 price;
    uint8 tokenVersion; // 6 = TOKEN_TAXED_V3
    uint256 r;
    uint256 h;
    uint256 k;
    uint256 dexSupplyThresh;
    address quoteTokenAddress; // 0 = native BNB
    bool nativeToQuoteSwapEnabled;
    bytes32 extensionID;
    uint256 buyTaxRate;
    uint256 sellTaxRate;
    address pool;
    uint256 progress;
    uint8 lpFeeProfile;
    uint8 dexId;
}

interface IFlapPortal {
    struct ExactInputParams {
        address inputToken; // address(0) for native BNB
        address outputToken; // address(0) for native BNB
        uint256 inputAmount;
        uint256 minOutputAmount;
        bytes permitData;
    }

    struct QuoteExactInputParams {
        address inputToken;
        address outputToken;
        uint256 inputAmount;
    }

    function getTokenV8Safe(address token) external view returns (FlapTokenState memory);
    function swapExactInput(ExactInputParams calldata params) external payable returns (uint256 outputAmount);
    /// @dev Not a view: call it through `eth_call`.
    function quoteExactInput(QuoteExactInputParams calldata params) external returns (uint256 outputAmount);
}

interface IPancakeV2Factory {
    function getPair(address tokenA, address tokenB) external view returns (address);
}

interface IPancakeV2Pair {
    function factory() external view returns (address);
    function token0() external view returns (address);
    function token1() external view returns (address);
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
    function price0CumulativeLast() external view returns (uint256);
    function price1CumulativeLast() external view returns (uint256);
    function swap(uint256 amount0Out, uint256 amount1Out, address to, bytes calldata data) external;
}

interface IWBNB {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}
