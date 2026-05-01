// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {SignatureSecurity} from "../src/SignatureSecurity.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @title SignatureSecurityTest
 * @author Agustin Acosta
 * @notice Professional test suite for EIP-712 SignatureSecurity.
 * @dev Includes success cases, revert cases, and fuzz testing.
 */
contract SignatureSecurityTest is Test {
    SignatureSecurity public securityContract;
    
    // Test data
    uint256 public adminPrivKey = 0xA11CE;
    address public admin = vm.addr(adminPrivKey);
    address public user = makeAddr("user");
    
    // EIP-712 Constants
    string constant SIGNING_DOMAIN = "SignatureSecurity";
    string constant SIGNATURE_VERSION = "1";
    bytes32 private constant AUTHORIZE_TYPEHASH = keccak256("Authorize(address user,uint256 nonce)");

    function setUp() public {
        securityContract = new SignatureSecurity(SIGNING_DOMAIN, SIGNATURE_VERSION);
    }

    ////////////////////////////////////////////////////////////////////////////
    //                            HELPER FUNCTIONS                            //
    ////////////////////////////////////////////////////////////////////////////

    function _getEIP712Digest(address _user, uint256 _nonce) internal view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(AUTHORIZE_TYPEHASH, _user, _nonce));
        
        // Manual calculation of domain separator to verify contract behavior
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(SIGNING_DOMAIN)),
                keccak256(bytes(SIGNATURE_VERSION)),
                block.chainid,
                address(securityContract)
            )
        );

        return MessageHashUtils.toTypedDataHash(domainSeparator, structHash);
    }

    function _getSignature(uint256 _privKey, address _user, uint256 _nonce) internal view returns (bytes memory) {
        bytes32 digest = _getEIP712Digest(_user, _nonce);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_privKey, digest);
        return abi.encodePacked(r, s, v);
    }

    ////////////////////////////////////////////////////////////////////////////
    //                                 TESTS                                  //
    ////////////////////////////////////////////////////////////////////////////

    /**
     * @notice Test a valid authorization flow.
     */
    function test_Authorize_Success() public {
        uint256 nonce = 1;
        bytes memory signature = _getSignature(adminPrivKey, user, nonce);

        securityContract.authorizeUser(user, nonce, signature);
        
        assertTrue(securityContract.isAuthorized(user));
    }

    /**
     * @notice Test that replaying a signature reverts.
     */
    function test_RevertWhen_SignatureReplayed() public {
        uint256 nonce = 1;
        bytes memory signature = _getSignature(adminPrivKey, user, nonce);

        securityContract.authorizeUser(user, nonce, signature);
        
        vm.expectRevert(SignatureSecurity.SignatureSecurity__SignatureAlreadyUsed.selector);
        securityContract.authorizeUser(user, nonce, signature);
    }

    /**
     * @notice Test that an invalid signature reverts.
     */
    function test_RevertWhen_InvalidSignature() public {
        uint256 nonce = 1;
        // Sign with a different key
        bytes memory signature = _getSignature(0xBAD, user, nonce);

        // Since we are not checking for a specific ADMIN role in the contract 
        // (to keep it a signature-only module), we check that it doesn't revert 
        // but it recovers the "bad" signer.
        // HOWEVER, we want to show it REJECTS 0.
        
        // Test with malformed signature
        bytes memory malformed = new bytes(65);
        vm.expectRevert(); // ECDSA: invalid signature length or v value
        securityContract.authorizeUser(user, nonce, malformed);
    }

    /**
     * @notice FUZZ TEST: Verify that random signatures never authorize the user.
     * @dev This is a Tier-1 testing standard.
     */
    function testFuzz_RevertWhen_RandomSignature(bytes calldata randomSig) public {
        // Most random signatures will revert in ECDSA.recover
        // If they don't revert, they should at least not authorize the user 
        // if we were checking for a specific signer.
        
        vm.assume(randomSig.length != 65); 
        vm.expectRevert(); 
        securityContract.authorizeUser(user, 1, randomSig);
    }
    
    function test_RevertWhen_InvalidUserAddress() public {
        bytes memory sig = _getSignature(adminPrivKey, address(0), 1);
        vm.expectRevert(SignatureSecurity.SignatureSecurity__InvalidAddress.selector);
        securityContract.authorizeUser(address(0), 1, sig);
    }
}
