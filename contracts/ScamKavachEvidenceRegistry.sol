// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title ScamKavachEvidenceRegistry
 * @notice Minimal timestamped evidence-digest registry for SCAM KAVACH on Polygon Amoy Testnet (Chain ID 80002).
 *
 * Privacy & Security Design:
 * - Accepts ONLY a 32-byte SHA-256 cryptographic digest (`bytes32 evidenceHash`) computed off-chain
 *   from a canonical non-PII report representation.
 * - Never stores raw messages, URLs, phone numbers, UPI IDs, OTPs, PINs, passwords, screenshots,
 *   OCR transcripts, personal identities, or complaint narratives on-chain.
 * - Duplicate digests are rejected explicitly rather than silently overwriting the original timestamp.
 */
contract ScamKavachEvidenceRegistry {
    struct EvidenceRecord {
        address submitter;
        uint64 anchoredAt;
        uint64 blockNumber;
        bool exists;
    }

    mapping(bytes32 => EvidenceRecord) private _records;

    event EvidenceAnchored(
        bytes32 indexed evidenceHash,
        address indexed submitter,
        uint64 anchoredAt,
        uint64 blockNumber
    );

    error InvalidEvidenceHash();
    error EvidenceAlreadyAnchored(bytes32 evidenceHash, address existingSubmitter, uint64 anchoredAt);

    /**
     * @notice Anchor a SHA-256 report digest on Polygon Amoy Testnet.
     * @param evidenceHash 32-byte SHA-256 hash of the canonical non-PII SCAM KAVACH report JSON.
     */
    function anchorEvidence(bytes32 evidenceHash) external {
        if (evidenceHash == bytes32(0)) {
            revert InvalidEvidenceHash();
        }

        EvidenceRecord storage existing = _records[evidenceHash];
        if (existing.exists) {
            revert EvidenceAlreadyAnchored(evidenceHash, existing.submitter, existing.anchoredAt);
        }

        uint64 ts = uint64(block.timestamp);
        uint64 blk = uint64(block.number);

        _records[evidenceHash] = EvidenceRecord({
            submitter: msg.sender,
            anchoredAt: ts,
            blockNumber: blk,
            exists: true
        });

        emit EvidenceAnchored(evidenceHash, msg.sender, ts, blk);
    }

    /**
     * @notice Verify whether a report digest has been anchored and inspect its recorded metadata.
     * @param evidenceHash 32-byte SHA-256 hash recomputed from the local report.
     * @return anchored True if present in registry storage.
     * @return submitter Address that signed the anchor transaction.
     * @return anchoredAt Unix timestamp (seconds) recorded by the block.
     * @return blockNumber Block height at which the digest was anchored.
     */
    function verifyEvidence(bytes32 evidenceHash)
        external
        view
        returns (
            bool anchored,
            address submitter,
            uint64 anchoredAt,
            uint64 blockNumber
        )
    {
        EvidenceRecord memory rec = _records[evidenceHash];
        return (rec.exists, rec.submitter, rec.anchoredAt, rec.blockNumber);
    }
}
