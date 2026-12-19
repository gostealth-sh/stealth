// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @title FeeCollector
/// @notice Receives the vault's BNB exit fees, and what private operations reserved for gas and did not use. Anyone
///         can call `split`, which halves what has arrived since the last split: half is owed to the team's recipient,
///         half to StealthBurner, which buys STEALTH and burns it. Each half is paid at once; one that its receiver
///         refuses stays owed and is paid by a later call. Nothing here buys or reads a price.
/// @dev Behind an ERC-1967 proxy. The burner is an immutable of the implementation: only an upgrade, by the upgrader,
///      can send the burn half elsewhere. The admin sets the team's recipient.
contract FeeCollector is Initializable, AccessControlUpgradeable, UUPSUpgradeable, ReentrancyGuardTransient {
    /// @notice Replaces the implementation, and grants and revokes this role: the admin cannot make itself an upgrader.
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @notice Receives the burn half: StealthBurner.
    address public immutable burner;

    /// @notice Receives the team's half. While it is zero, or refuses the BNB, the half accrues in `teamOwed`.
    address public teamRecipient;
    /// @notice The team's half received and not yet paid.
    uint256 public teamOwed;
    /// @notice The burn half received and not yet paid to the burner (only while the burner refuses it).
    uint256 public burnOwed;
    /// @notice All the BNB paid to the burner.
    uint256 public totalToBurner;

    event Split(uint256 amount, uint256 teamShare, uint256 burnShare);
    event TeamPaid(address indexed recipient, uint256 amount);
    event BurnerPaid(address indexed burner, uint256 amount);
    event TeamRecipientChanged(address indexed previousRecipient, address indexed newRecipient);

    error ZeroAddress();
    error NotAContract();

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(address burner_) {
        if (burner_ == address(0)) revert ZeroAddress();
        if (burner_.code.length == 0) revert NotAContract();
        burner = burner_;
        _disableInitializers();
    }

    /// @param admin Sets the team's recipient, and grants and revokes the admin role.
    /// @param upgrader Upgrades the contract, and grants and revokes the upgrader role.
    /// @param teamRecipient_ Who receives the team's half (zero to let it accrue until one is set).
    function initialize(address admin, address upgrader, address teamRecipient_) external initializer {
        if (admin == address(0) || upgrader == address(0)) revert ZeroAddress();
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, upgrader);
        _setRoleAdmin(UPGRADER_ROLE, UPGRADER_ROLE);
        teamRecipient = teamRecipient_;
        emit TeamRecipientChanged(address(0), teamRecipient_);
    }

    /// @notice Sets who receives the team's half from now on, and pays it what is owed.
    function setTeamRecipient(address newRecipient) external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        emit TeamRecipientChanged(teamRecipient, newRecipient);
        teamRecipient = newRecipient;
        _split();
        _pay();
    }

    function _authorizeUpgrade(address) internal override onlyRole(UPGRADER_ROLE) {}

    /// @notice Halves the BNB that arrived since the last split between the team and the burner, and pays both what
    ///         they are owed. Anyone may call it.
    /// @return amount The BNB split by this call.
    function split() external nonReentrant returns (uint256 amount) {
        amount = _split();
        _pay();
    }

    /// @notice The BNB that arrived and is not yet split.
    function unsplit() external view returns (uint256) {
        return address(this).balance - teamOwed - burnOwed;
    }

    /// @dev The team's half rounds down; the burn half takes the odd wei.
    function _split() private returns (uint256 amount) {
        amount = address(this).balance - teamOwed - burnOwed;
        if (amount == 0) return 0;
        uint256 team = amount / 2;
        teamOwed += team;
        burnOwed += amount - team;
        emit Split(amount, team, amount - team);
    }

    /// @dev Never reverts: a receiver that refuses the BNB leaves it owed. Neither call copies what the receiver returns,
    ///      so a receiver that answers with more data than the gas left can pay for cannot revert the split.
    function _pay() private {
        uint256 toBurner = burnOwed;
        if (toBurner != 0) {
            burnOwed = 0;
            bool ok = LowLevelCall.callNoReturn(burner, toBurner, "");
            if (ok) {
                totalToBurner += toBurner;
                emit BurnerPaid(burner, toBurner);
            } else {
                burnOwed = toBurner;
            }
        }
        uint256 toTeam = teamOwed;
        address recipient = teamRecipient;
        if (toTeam != 0 && recipient != address(0)) {
            teamOwed = 0;
            bool ok = LowLevelCall.callNoReturn(recipient, toTeam, "");
            if (ok) emit TeamPaid(recipient, toTeam);
            else teamOwed = toTeam;
        }
    }

    receive() external payable {}
}
