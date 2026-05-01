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
    uint256 public verifierPrivKey = 0xA11CE;
    address public verifier = vm.addr(verifierPrivKey);
    address public user = makeAddr("user");
    
    // EIP-712 Constants
    string constant SIGNING_DOMAIN = "SignatureSecurity";
    string constant SIGNATURE_VERSION = "1";
    bytes32 private constant AUTHORIZE_TYPEHASH = 
        keccak256("Authorize(address user,uint256 nonce,uint256 deadline)");

    function setUp() public {
        securityContract = new SignatureSecurity(SIGNING_DOMAIN, SIGNATURE_VERSION, verifier);
    }

    ////////////////////////////////////////////////////////////////////////////
    //                            HELPER FUNCTIONS                            //
    ////////////////////////////////////////////////////////////////////////////

    function _getEIP712Digest(address _user, uint256 _nonce, uint256 _deadline) internal view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(AUTHORIZE_TYPEHASH, _user, _nonce, _deadline));
        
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

    function _getSignature(uint256 _privKey, address _user, uint256 _nonce, uint256 _deadline) internal view returns (bytes memory) {
        bytes32 digest = _getEIP712Digest(_user, _nonce, _deadline);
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
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _getEIP712Digest(user, nonce, deadline);
        bytes memory signature = _getSignature(verifierPrivKey, user, nonce, deadline);

        securityContract.authorizeUser(user, nonce, deadline, signature);
        
        assertTrue(securityContract.isAuthorized(user));
        assertTrue(securityContract.isHashUsed(digest));
    }

    /**
     * @notice Test that an expired signature reverts.
     */
    function test_RevertWhen_SignatureExpired() public {
        uint256 nonce = 1;
        uint256 deadline = block.timestamp - 1; // Expired 1 second ago
        bytes memory signature = _getSignature(verifierPrivKey, user, nonce, deadline);

        vm.expectRevert(SignatureSecurity.SignatureSecurity__SignatureExpired.selector);
        securityContract.authorizeUser(user, nonce, deadline, signature);
    }

    /**
     * @notice Test that an unauthorized signer reverts.
     */
    function test_RevertWhen_InvalidSigner() public {
        uint256 nonce = 1;
        uint256 deadline = block.timestamp + 1 hours;
        // Sign with a different key
        bytes memory signature = _getSignature(0xBAD, user, nonce, deadline);

        vm.expectRevert(SignatureSecurity.SignatureSecurity__InvalidSignature.selector);
        securityContract.authorizeUser(user, nonce, deadline, signature);
    }

    /**
     * @notice Test that replaying a signature reverts.
     */
    function test_RevertWhen_SignatureReplayed() public {
        uint256 nonce = 1;
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signature = _getSignature(verifierPrivKey, user, nonce, deadline);

        securityContract.authorizeUser(user, nonce, deadline, signature);
        
        vm.expectRevert(SignatureSecurity.SignatureSecurity__SignatureAlreadyUsed.selector);
        securityContract.authorizeUser(user, nonce, deadline, signature);
    }

    /**
     * @notice FUZZ TEST: Verify that random signatures never authorize the user.
     */
    function testFuzz_RevertWhen_RandomSignature(bytes calldata randomSig) public {
        vm.assume(randomSig.length != 65); 
        vm.expectRevert(); 
        securityContract.authorizeUser(user, 1, block.timestamp + 1, randomSig);
    }
    
    function test_RevertWhen_InvalidUserAddress() public {
        uint256 deadline = block.timestamp + 1;
        bytes memory sig = _getSignature(verifierPrivKey, address(0), 1, deadline);
        vm.expectRevert(SignatureSecurity.SignatureSecurity__InvalidAddress.selector);
        securityContract.authorizeUser(address(0), 1, deadline, sig);
    }

    function test_RevertWhen_VerifierIsZeroAddress() public {
        vm.expectRevert(SignatureSecurity.SignatureSecurity__InvalidAddress.selector);
        new SignatureSecurity(SIGNING_DOMAIN, SIGNATURE_VERSION, address(0));
    }

    function test_GetVerifier() public view {
        assertEq(securityContract.getVerifier(), verifier);
    }
}
