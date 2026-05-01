// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title VulnerableSignature
 * @author Agustin Acosta
 * @notice A pedagogical contract demonstrating common signature vulnerabilities.
 * @dev WARNING: This contract is for educational purposes only. It contains multiple
 * security flaws that can be exploited by attackers.
 * 
 * VULNERABILITIES DEMONSTRATED:
 * 1. Missing ecrecover(0) check: ecrecover returns address(0) on invalid signatures.
 * 2. Signature Malleability: Lack of 's' value range validation allows signature flipping.
 * 3. Insecure Hashing: Using abi.encodePacked makes the contract prone to hash collisions.
 * 4. Missing Domain Separator: Signatures can be replayed across different contracts.
 */
contract VulnerableSignature {
    ////////////////////////////////////////////////////////////////////////////
    //                            STATE VARIABLES                             //
    ////////////////////////////////////////////////////////////////////////////

    mapping(address => bool) public authorizedUsers;
    mapping(bytes32 => bool) public usedHashes;

    ////////////////////////////////////////////////////////////////////////////
    //                                 EVENTS                                 //
    ////////////////////////////////////////////////////////////////////////////
    
    event UserAuthorized(address indexed user, bytes32 indexed hash);
    event InvalidSignatureUsed(address indexed signer, bytes32 indexed hash);

    ////////////////////////////////////////////////////////////////////////////
    //                               FUNCTIONS                                //
    ////////////////////////////////////////////////////////////////////////////

    /**
     * @dev Vulnerable authorization function.
     * @notice This function is insecure because it doesn't validate if signer == 0.
     */
    function authorizeUser(
        uint8 v, 
        bytes32 r, 
        bytes32 s, 
        bytes32 hash,
        address user
    ) external {
        // VULNERABILITY: ecrecover returns address(0) for invalid inputs.
        // If an attacker provides v=0, r=0, s=0, signer becomes address(0).
        address signer = ecrecover(hash, v, r, s);
        
        // CRITICAL BUG: No check for require(signer != address(0)).
        
        // Check if hash has been used before (basic replay protection)
        require(!usedHashes[hash], "Hash already used");
        
        usedHashes[hash] = true;
        authorizedUsers[user] = true;
          
        emit UserAuthorized(user, hash);
        
        if (signer == address(0)) {
            emit InvalidSignatureUsed(signer, hash);
        }
    }
    
    /**
     * @dev Simple hash creation vulnerable to collisions.
     */
    function createAuthorizationHash(
        address user, 
        uint256 nonce
    ) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(user, nonce));
    }

    /**
     * @dev Recovers signer without malleability protection.
     */
    function recoverSigner(
        uint8 v, 
        bytes32 r, 
        bytes32 s, 
        bytes32 hash
    ) external pure returns (address) {
        return ecrecover(hash, v, r, s);
    }
}
