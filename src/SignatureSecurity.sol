// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/**
 * @title SignatureSecurity
 * @author Agustin Acosta
 * @notice Secure EIP-712 signature verification with built-in replay, malleability, and expiration protection.
 * @dev This contract demonstrates secure signature handling by:
 * 1. Using OpenZeppelin's ECDSA library to prevent malleability and ecrecover(0) exploits.
 * 2. Implementing EIP-712 for structured, human-readable data signing.
 * 3. Enforcing replay protection via nonces and hash tracking.
 * 4. Implementing temporal validity via deadlines.
 * 5. Restricting authorization to a specific trusted verifier.
 */
contract SignatureSecurity is EIP712 {
    using ECDSA for bytes32;

    ////////////////////////////////////////////////////////////////////////////
    //                             CUSTOM ERRORS                              //
    ////////////////////////////////////////////////////////////////////////////

    /// @notice Reverts when the recovered signer is not the expected authorized account.
    error SignatureSecurity__InvalidSignature();
    /// @notice Reverts when a signature is reused (replay attack protection).
    error SignatureSecurity__SignatureAlreadyUsed();
    /// @notice Reverts when the provided address is the zero address.
    error SignatureSecurity__InvalidAddress();
    /// @notice Reverts when the signature has expired based on the deadline.
    error SignatureSecurity__SignatureExpired();

    ////////////////////////////////////////////////////////////////////////////
    //                            STATE VARIABLES                             //
    ////////////////////////////////////////////////////////////////////////////

    /// @notice Trusted address that must sign all authorization requests.
    address private immutable i_verifier;

    /// @notice Mapping to track if a specific signature hash has been processed.
    mapping(bytes32 => bool) private s_usedHashes;
    /// @notice Mapping of authorized users in the system.
    mapping(address => bool) private s_authorizedUsers;

    /// @dev Typehash for EIP-712 "Authorize" structure.
    bytes32 private constant AUTHORIZE_TYPEHASH = 
        keccak256("Authorize(address user,uint256 nonce,uint256 deadline)");

    ////////////////////////////////////////////////////////////////////////////
    //                                 EVENTS                                 //
    ////////////////////////////////////////////////////////////////////////////

    /// @notice Emitted when a user is successfully authorized via signature.
    event UserAuthorized(address indexed user, bytes32 indexed digest);

    ////////////////////////////////////////////////////////////////////////////
    //                               FUNCTIONS                                //
    ////////////////////////////////////////////////////////////////////////////

    /**
     * @notice Initializes the EIP-712 domain separator and the trusted verifier.
     * @param _name The name of the signing domain.
     * @param _version The version of the signing domain.
     * @param _verifier The address of the trusted signer.
     */
    constructor(
        string memory _name, 
        string memory _version, 
        address _verifier
    ) EIP712(_name, _version) {
        if (_verifier == address(0)) revert SignatureSecurity__InvalidAddress();
        i_verifier = _verifier;
    }

    /**
     * @notice Authorizes a user using an EIP-712 signature from the trusted verifier.
     * @dev Validates the signature, checks for replays, and enforces deadlines.
     * @param _user The address to be authorized.
     * @param _nonce A unique identifier to prevent replay attacks.
     * @param _deadline The timestamp after which the signature is no longer valid.
     * @param _signature The 65-byte ECDSA signature.
     */
    function authorizeUser(
        address _user,
        uint256 _nonce,
        uint256 _deadline,
        bytes calldata _signature
    ) external {
        if (_user == address(0)) revert SignatureSecurity__InvalidAddress();
        if (block.timestamp > _deadline) revert SignatureSecurity__SignatureExpired();

        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(AUTHORIZE_TYPEHASH, _user, _nonce, _deadline))
        );

        if (s_usedHashes[digest]) revert SignatureSecurity__SignatureAlreadyUsed();

        // Recover the signer and ensure it matches the trusted verifier.
        address signer = digest.recover(_signature);
        
        if (signer != i_verifier) revert SignatureSecurity__InvalidSignature();

        s_usedHashes[digest] = true;
        s_authorizedUsers[_user] = true;

        emit UserAuthorized(_user, digest);
    }

    ////////////////////////////////////////////////////////////////////////////
    //                            VIEW FUNCTIONS                              //
    ////////////////////////////////////////////////////////////////////////////

    /**
     * @notice Returns the address of the trusted verifier.
     */
    function getVerifier() external view returns (address) {
        return i_verifier;
    }

    /**
     * @notice Returns whether a user is authorized.
     * @param _user The address to check.
     */
    function isAuthorized(address _user) external view returns (bool) {
        return s_authorizedUsers[_user];
    }

    /**
     * @notice Returns whether a signature hash has been used.
     * @param _digest The hash of the signature.
     */
    function isHashUsed(bytes32 _digest) external view returns (bool) {
        return s_usedHashes[_digest];
    }
}
