// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title DeviceRegistry
/// @notice Stage 5 of the BEdX25519 simulation: an on-chain registry that
///         stores IoT device public keys (X25519 for key exchange,
///         Ed25519 for signatures) and their active/revoked status.
///
/// @dev IMPORTANT: This contract NEVER stores private keys. Private keys
///      must remain on the IoT device at all times. If a private key were
///      ever stored on-chain, it would be:
///        1. Permanently public (every full node holds a copy of chain
///           state, forever -- blockchains are append-only/immutable).
///        2. Visible to literally anyone who can query the chain, since
///           there is no built-in access control on stored state, only
///           on the functions that write it.
///        3. Impossible to "revoke" or rotate away from silently -- an
///           attacker who scraped the historical state could always
///           recover an old private key, even after a "key update".
///      Only public keys are ever registered here; that is exactly what
///      public-key cryptography is designed to let you share safely.
///
///      Covers registration (Section 5.1, Algorithm 2), on-chain reads
///      used during D2D key exchange (Section 5.2, Algorithm 3), X25519
///      key updates (Section 5.3, Algorithm 5), and revocation
///      (Section 5.4, Algorithm 6).
contract DeviceRegistry {
    /// @notice The Registration Authority (RA) address, the only account
    ///         permitted to register devices in this stage.
    address public owner;

    struct Device {
        bytes32 x25519PublicKey; // X25519 public key (32 raw bytes)
        bytes32 ed25519PublicKey; // Ed25519 public key (32 raw bytes)
        bool revoked; // true once a device has been revoked (Section 5.4)
        bool registered; // true once a device has been registered
    }

    /// @dev Device IDs are 8 bytes per the BEdX25519 paper's Algorithm 1
    ///      (SHA-256 of the public keys + timestamp, folded down to 64
    ///      bits via XOR of four 64-bit chunks). See registration_authority
    ///      /ra.py for the Python implementation of this algorithm.
    mapping(bytes8 => Device) private devices;

    /// @notice Emitted whenever a new device is registered (Section 5.1).
    event DeviceRegistered(
        bytes8 indexed deviceId,
        bytes32 x25519PublicKey,
        bytes32 ed25519PublicKey
    );

    /// @notice Emitted whenever a device's X25519 public key is updated
    ///         (Section 5.3, Algorithm 5: On-chain key update).
    event DeviceKeyUpdated(bytes8 indexed deviceId, bytes32 newX25519PublicKey);

    /// @notice Emitted when a device is revoked (Section 5.4, Algorithm 6).
    event DeviceRevoked(bytes8 indexed deviceId);

    modifier onlyAuthorized() {
        require(msg.sender == owner, "DeviceRegistry: caller is not the Registration Authority");
        _;
    }

    constructor() {
        // Whoever deploys the contract becomes the Registration Authority.
        // In scripts/compile_and_deploy.py we deploy from the RA's Ganache
        // account, so `owner` is automatically set correctly.
        owner = msg.sender;
    }

    /// @notice Register a new device's public keys under a unique device ID.
    /// @dev Reverts if the device ID has already been used (prevents
    ///      duplicate registration, per the project brief).
    function registerDevice(
        bytes8 deviceId,
        bytes32 x25519PublicKey,
        bytes32 ed25519PublicKey
    ) external onlyAuthorized {
        require(!devices[deviceId].registered, "DeviceRegistry: device ID already registered");

        devices[deviceId] = Device({
            x25519PublicKey: x25519PublicKey,
            ed25519PublicKey: ed25519PublicKey,
            revoked: false,
            registered: true
        });

        emit DeviceRegistered(deviceId, x25519PublicKey, ed25519PublicKey);
    }

    /// @notice Return the full Device record for a given device ID.
    function getDevice(bytes8 deviceId) external view returns (Device memory) {
        require(devices[deviceId].registered, "DeviceRegistry: device not registered");
        return devices[deviceId];
    }

    /// @notice Return only the X25519 public key for a device.
    function getX25519PublicKey(bytes8 deviceId) external view returns (bytes32) {
        require(devices[deviceId].registered, "DeviceRegistry: device not registered");
        return devices[deviceId].x25519PublicKey;
    }

    /// @notice Return only the Ed25519 public key for a device.
    function getEd25519PublicKey(bytes8 deviceId) external view returns (bytes32) {
        require(devices[deviceId].registered, "DeviceRegistry: device not registered");
        return devices[deviceId].ed25519PublicKey;
    }

    /// @notice Check whether a device has been revoked.
    function isRevoked(bytes8 deviceId) external view returns (bool) {
        require(devices[deviceId].registered, "DeviceRegistry: device not registered");
        return devices[deviceId].revoked;
    }

    /// @notice Update a device's X25519 public key (Section 5.3, Algorithm 5).
    /// @dev Only the RA may call this, and only after it has independently
    ///      verified the device's Ed25519 signature over the update request
    ///      off-chain (see registration_authority/ra.py::update_device_key).
    ///      Reverts if the device does not exist or is revoked, mirroring
    ///      Algorithm 5's REVERT branches exactly.
    function updateX25519PublicKey(bytes8 deviceId, bytes32 newX25519PublicKey)
        external
        onlyAuthorized
    {
        require(devices[deviceId].registered, "DeviceRegistry: device not registered");
        require(!devices[deviceId].revoked, "DeviceRegistry: device is revoked");

        devices[deviceId].x25519PublicKey = newX25519PublicKey;
        emit DeviceKeyUpdated(deviceId, newX25519PublicKey);
    }

    /// @notice Revoke a device (Section 5.4, Algorithm 6).
    /// @dev Once revoked, a device ID can never be un-revoked or reused;
    ///      the device must re-register under a brand-new ID with fresh
    ///      key pairs (paper Section 5.4). Reverts if the device does not
    ///      exist or is already revoked.
    function revokeDevice(bytes8 deviceId) external onlyAuthorized {
        require(devices[deviceId].registered, "DeviceRegistry: device not registered");
        require(!devices[deviceId].revoked, "DeviceRegistry: device already revoked");

        devices[deviceId].revoked = true;
        emit DeviceRevoked(deviceId);
    }
}
