# SCAM KAVACH Evidence Registry Smart Contract

`ScamKavachEvidenceRegistry.sol` is a minimal, non-upgradeable Solidity registry designed for **Polygon Amoy Testnet (Chain ID: `80002` / `0x13882`)**.

## Purpose & Integrity Guarantee

- Stores **only** a `bytes32` SHA-256 digest computed from a deterministic canonical JSON summary of an approved SCAM KAVACH report, alongside `msg.sender` (`submitter`), `block.timestamp`, and `block.number`.
- Stores **zero PII**: no raw messages, suspicious URLs, phone numbers, UPI IDs, OTPs, PINs, passwords, screenshots, OCR text, personal details, or narrative complaint drafts ever enter contract storage or calldata.
- **Important limitation**: Blockchain verification proves **when** a specific cryptographic report digest was anchored and that the local report still matches that digest bit-for-bit. It does **not** prove whether underlying fraud allegations are true.

## ABI Summary

- `anchorEvidence(bytes32 evidenceHash)` (`0x09561a57`):
  - Reverts with `InvalidEvidenceHash()` if `evidenceHash == bytes32(0)`.
  - Reverts with `EvidenceAlreadyAnchored(evidenceHash, submitter, anchoredAt)` if the digest already exists.
  - Emits `EvidenceAnchored(bytes32 indexed evidenceHash, address indexed submitter, uint64 anchoredAt, uint64 blockNumber)`.
- `verifyEvidence(bytes32 evidenceHash)` (`0x9136d41e`):
  - Read-only `view` method returning `(bool anchored, address submitter, uint64 anchoredAt, uint64 blockNumber)`.

## Deployment Instructions (Polygon Amoy Testnet Only — Manual Setup)

Do **not** deploy to mainnet or commit private keys/RPC credentials to the repository.

1. Obtain free Polygon Amoy testnet POL from an official Amoy faucet for gas.
2. Compile `contracts/ScamKavachEvidenceRegistry.sol` with Solidity `^0.8.24` (via Remix IDE, Foundry `forge create`, or Hardhat).
3. Select network **Polygon Amoy Testnet** (Chain ID `80002`, explorer `https://amoy.polygonscan.com`).
4. Deploy `ScamKavachEvidenceRegistry` using a dedicated test wallet.
5. Configure environment variables (server-side `.env` or Render Dashboard, never committed):

```env
POLYGON_AMOY_CHAIN_ID=80002
POLYGON_AMOY_RPC_URL=https://rpc-amoy.polygon.technology
POLYGON_AMOY_CONTRACT_ADDRESS=0xYourDeployedAmoyContractAddress
# Optional: leave unset to always require user MetaMask / EIP-1193 wallet signing in the browser
# POLYGON_AMOY_SIGNER_PRIVATE_KEY=0x...
```

6. For frontend-only wallet flows without setting backend RPC credentials, users can connect MetaMask / an EIP-1193 wallet switched to **Polygon Amoy Testnet (`0x13882`)** once `POLYGON_AMOY_CONTRACT_ADDRESS` is configured (or entered cleanly in the Verification card when testing a deployed Amoy contract).
