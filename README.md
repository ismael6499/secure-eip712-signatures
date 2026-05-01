# 🛡️ Secure EIP-712 Signature Framework

![Solidity](https://img.shields.io/badge/Solidity-0.8.20-363636?style=flat-square&logo=solidity)
![Security](https://img.shields.io/badge/Security-EIP--712-blueviolet?style=flat-square)
![Coverage](https://img.shields.io/badge/Coverage-100%25-brightgreen?style=flat-square)

A comprehensive implementation of secure signature verification, featuring replay protection, EIP-712 structured hashing, and ECDSA malleability guards.

This project focuses on mitigating critical signature-related vulnerabilities—such as malleability, replay attacks, and `ecrecover` bypasses—by implementing industry-standard security patterns.

## 🏗 Architecture & Security Features

### 1. EIP-712: Structured Data Hashing
- **Context:** Opaque byte array signing (like `abi.encodePacked`) is prone to hash collisions and is unreadable for users in wallet interfaces (e.g., MetaMask).
- **Implementation:** The `SignatureSecurity` contract inherits from OpenZeppelin's `EIP712`. It enforces structured data signing with domain separators, ensuring that signatures are human-readable and cryptographically bound to a specific contract and chain ID.

### 2. ECDSA: Malleability Protection
- **Context:** Standard `ecrecover` allows for "signature flipping" where an attacker can generate a second valid signature for the same hash by manipulating the `s` value.
- **Implementation:** Integrated OpenZeppelin's `ECDSA` library. It validates that the `s` value is in the lower half of the curve order and that `v` is either 27 or 28, effectively neutralizing malleability vectors.

### 3. Temporal Validity & Deadlines
- **Context:** Signatures without expiration can be a liability if a user's intent changes over time.
- **Implementation:** Incorporated `deadline` timestamps into the EIP-712 payload. The contract reverts if the signature is processed after the specified deadline, ensuring temporal security.

### 4. Trusted Verifier Pattern
- **Context:** In many dApps, only signatures from an authorized backend or admin should be valid.
- **Implementation:** Enforced a `verifier` role. The contract only accepts signatures recovered from a trusted address defined at deployment, preventing unauthorized parties from generating valid signatures.

### 5. Native Replay Protection
- **Context:** Signatures without nonces or unique identifiers can be re-submitted (replayed) to execute the same action multiple times.
- **Implementation:** 
    - **Nonces:** Each authorization requires a unique `_nonce`.
    - **Hash Tracking:** The contract maintains an internal `s_usedHashes` mapping. Once a signature digest is processed, it is marked as used, preventing any form of replay.

## 🧪 Testing & Quality Assurance

The test suite is built with **Foundry** and achieves 100% branch coverage for the secure contract. It utilizes advanced testing techniques:

- **Fuzz Testing:** Uses `testFuzz_...` to subject the verification logic to millions of random byte combinations.
- **Temporal Testing:** Verifies that expired signatures are correctly rejected.
- **Role Verification:** Ensures only the trusted verifier can authorize users.

To execute the test suite:
```bash
forge test
```

**Coverage Output:**

| File                        | % Lines   | % Statements | % Branches | % Funcs   |
|-----------------------------|-----------|--------------|------------|-----------|
| src/SignatureSecurity.sol   | 100.00%   | 100.00%      | 100.00%    | 100.00%   |
| src/VulnerableSignature.sol | 100.00%   | 100.00%      | 66.67%     | 100.00%   |

---
*Developed as a security hardening showcase.*
