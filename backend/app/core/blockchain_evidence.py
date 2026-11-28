from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import time
import unicodedata
from dataclasses import dataclass
from typing import Any

import httpx

from app.config import Settings
from app.schemas.scan import (
    ZERO_BYTES32_HEX,
    BlockchainAnchorResponse,
    BlockchainStatusResponse,
    BlockchainVerifyResponse,
    CanonicalDigestResponse,
    CanonicalEvidenceReport,
    CanonicalEvidenceSnapshotV2,
    CanonicalV2CommitmentRequest,
    CanonicalV2CommitmentResponse,
    LocalizedText,
    RedactedCanonicalEnvelopeV2,
    V2EphemeralSecrets,
)

POLYGON_AMOY_CHAIN_ID = 80002
POLYGON_AMOY_NETWORK_NAME = "Polygon Amoy Testnet"
POLYGON_AMOY_DEFAULT_EXPLORER = "https://amoy.polygonscan.com"
MAX_AMOY_GAS_PRICE_WEI = 500_000_000_000  # 500 Gwei safety cap against rogue RPC fee spikes

# Precomputed Keccak-256 Ethereum selectors / topics matching contracts/ScamKavachEvidenceRegistry.sol
ANCHOR_EVIDENCE_SELECTOR = "09561a57"  # keccak256("anchorEvidence(bytes32)")[:4]
VERIFY_EVIDENCE_SELECTOR = "9136d41e"  # keccak256("verifyEvidence(bytes32)")[:4]
EVIDENCE_ANCHORED_TOPIC0 = (
    "0x015db38f95b60b8b91e4b580ce36ab364e135891266b0faf29585ee3b67421af"
)

BYTES32_HEX_RE = re.compile(r"^0x[a-f0-9]{64}$")
TX_HASH_RE = re.compile(r"^0x[a-fA-F0-9]{64}$")
ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
PRIVATE_KEY_RE = re.compile(r"^(?:0x)?[a-fA-F0-9]{64}$")

# Defensive guards ensuring raw PII / credentials never sneak into canonical report payloads.
RAW_PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s.-]?|0)?[6-9]\d{9}(?!\d)")
RAW_UPI_RE = re.compile(
    r"\b[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}@(?:oksbi|okicici|okhdfcbank|okaxis|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|apl|upi|fbl|kotak|indus|sbi|icici|hdfc|axis)\b",
    re.IGNORECASE,
)
RAW_SECRET_RE = re.compile(
    r"(?:\b(?:otp|upi\s*pin|mpin|cvv)\b\s*(?:is|no\.?|:|=)?\s*\d{4,8}\b|\b(?:password|seed\s*phrase|mnemonic|private\s*key)\b\s*(?:is|:|=)\s*\S{4,}|https?://)",
    re.IGNORECASE,
)

INTEGRITY_NOTE = LocalizedText(
    en="Blockchain verification proves timestamped cryptographic digest integrity only — it does not prove whether scam allegations are factually true.",
    hi="ब्लॉकचेन सत्यापन केवल रिपोर्ट के क्रिप्टोग्राफ़िक हैश और समय की अखंडता साबित करता है—यह आरोपों के सत्य होने का प्रमाण नहीं है।",
)

ON_CHAIN_PRIVACY_NOTE = LocalizedText(
    en="Only the 32-byte SHA-256 report digest enters calldata (`anchorEvidence(bytes32)`). Zero raw messages, URLs, phones, UPIs, OTPs, screenshots, or narrative details leave for the chain.",
    hi="ब्लॉकचेन पर केवल 32-बाइट का SHA-256 डाइजेस्ट भेजा जाता है। कोई मूल संदेश, URL, फ़ोन, UPI, OTP, स्क्रीनशॉट या शिकायत विवरण ऑन-चेन नहीं जाता।",
)


# ---------------------------------------------------------------------------
# Minimal pure-Python Keccak-256, ABI encoding, RLP, and secp256k1 (stdlib only)
# ---------------------------------------------------------------------------
def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (distinct from FIPS SHA3-256 domain separation)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    lanes = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
        for rnd in range(24):
            c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rotl64(lanes[x][y], _KECCAK_ROT[x][y])
            for x in range(5):
                for y in range(5):
                    lanes[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
            lanes[0][0] ^= _KECCAK_RC[rnd]

    out = bytearray()
    for i in range(4):
        out.extend(lanes[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)


# secp256k1 domain parameters
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mult(k: int, point: tuple[int, int]) -> tuple[int, int]:
    acc: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    assert acc is not None
    return acc


def _int_to_min_be(val: int) -> bytes:
    if val == 0:
        return b""
    length = (val.bit_length() + 7) // 8
    return val.to_bytes(length, "big")


def _rlp_encode(item: Any) -> bytes:
    if isinstance(item, int):
        data = _int_to_min_be(item)
        return _rlp_encode(data)
    if isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
        if len(raw) == 1 and raw[0] < 0x80:
            return raw
        if len(raw) <= 55:
            return bytes([0x80 + len(raw)]) + raw
        len_bytes = _int_to_min_be(len(raw))
        return bytes([0xB7 + len(len_bytes)]) + len_bytes + raw
    if isinstance(item, (list, tuple)):
        payload = b"".join(_rlp_encode(sub) for sub in item)
        if len(payload) <= 55:
            return bytes([0xC0 + len(payload)]) + payload
        len_bytes = _int_to_min_be(len(payload))
        return bytes([0xF7 + len(len_bytes)]) + len_bytes + payload
    raise TypeError(f"Unsupported RLP item: {type(item)}")


def derive_eth_address(private_key_hex: str) -> str:
    clean = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv = int(clean, 16)
    if not (1 <= priv < _N):
        raise ValueError("Invalid secp256k1 private key scalar.")
    px, py = _scalar_mult(priv, _G)
    pub_uncompressed = px.to_bytes(32, "big") + py.to_bytes(32, "big")
    addr = keccak256(pub_uncompressed)[-20:].hex()
    return f"0x{addr}"


def _rfc6979_k(priv: int, msg_hash32: bytes) -> int:
    x = priv.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + msg_hash32, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + msg_hash32, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_eip155_legacy_tx(
    *,
    nonce: int,
    gas_price_wei: int,
    gas_limit: int,
    to_address: str,
    data_bytes: bytes,
    chain_id: int,
    private_key_hex: str,
) -> bytes:
    """Sign an EIP-155 legacy EVM transaction cleanly using only Python stdlib."""
    clean_pk = private_key_hex[2:] if private_key_hex.startswith("0x") else private_key_hex
    priv = int(clean_pk, 16)
    if not (1 <= priv < _N):
        raise ValueError("Invalid signer key.")
    to_bytes = bytes.fromhex(to_address[2:])

    unsigned_fields = [nonce, gas_price_wei, gas_limit, to_bytes, 0, data_bytes, chain_id, 0, 0]
    tx_hash = keccak256(_rlp_encode(unsigned_fields))

    nonce_k = _rfc6979_k(priv, tx_hash)
    rx, ry = _scalar_mult(nonce_k, _G)
    if rx >= _N or rx == 0:
        raise RuntimeError("Non-canonical x-coordinate during ECDSA signing.")
    r = rx
    z = int.from_bytes(tx_hash, "big")
    s = (pow(nonce_k, -1, _N) * (z + r * priv)) % _N
    if s == 0:
        raise RuntimeError("Invalid s during ECDSA signing.")

    y_parity = ry & 1
    # EIP-2 low-s canonicalization
    if s > _N // 2:
        s = _N - s
        y_parity ^= 1

    v = y_parity + 35 + 2 * chain_id
    signed_fields = [nonce, gas_price_wei, gas_limit, to_bytes, 0, data_bytes, v, r, s]
    return _rlp_encode(signed_fields)


# ---------------------------------------------------------------------------
# Canonicalization, SHA-256 Digest & Privacy Guards
# ---------------------------------------------------------------------------
class PrivacyViolationError(ValueError):
    """Raised when unmasked PII or raw text tries to enter a blockchain payload."""


def _assert_no_raw_pii_text(value: str, field_name: str) -> str:
    normalized = unicodedata.normalize("NFC", value).strip()
    if RAW_PHONE_RE.search(normalized):
        raise PrivacyViolationError(f"Unmasked phone number rejected from canonical field '{field_name}'.")
    if RAW_UPI_RE.search(normalized):
        raise PrivacyViolationError(f"Unmasked UPI ID rejected from canonical field '{field_name}'.")
    if RAW_SECRET_RE.search(normalized):
        raise PrivacyViolationError(f"Raw URL or secret credential rejected from canonical field '{field_name}'.")
    return normalized


def normalize_canonical_report(report: CanonicalEvidenceReport) -> dict[str, Any]:
    """Build strictly ordered, privacy-clean canonical dict matching JS implementation 1:1."""
    clean_id = _assert_no_raw_pii_text(report.reportId, "reportId")
    clean_ts = _assert_no_raw_pii_text(report.scanTimestamp, "scanTimestamp")
    clean_cat = _assert_no_raw_pii_text(report.scamCategoryKey, "scamCategoryKey")

    clean_rule_ids = sorted({_assert_no_raw_pii_text(r, "ruleIds") for r in report.ruleIds if r.strip()})
    clean_cats = sorted(
        {_assert_no_raw_pii_text(c, "maskedFindingCategories") for c in report.maskedFindingCategories if c.strip()}
    )
    clean_url_digests = sorted({d.lower() for d in report.urlDigests})

    for d in clean_url_digests:
        if not BYTES32_HEX_RE.match(d):
            raise PrivacyViolationError("Each urlDigests entry must be a 32-byte 0x SHA-256 digest.")

    draft_digest = report.complaintDraftSha256.lower()
    if not BYTES32_HEX_RE.match(draft_digest):
        raise PrivacyViolationError("complaintDraftSha256 must be a valid 0x SHA-256 hex digest.")

    return {
        "complaintDraftSha256": draft_digest,
        "containsPaymentQr": bool(report.containsPaymentQr),
        "entityCounts": {
            "maskedPhoneCount": int(report.entityCounts.maskedPhoneCount),
            "maskedUpiCount": int(report.entityCounts.maskedUpiCount),
            "urlCount": int(report.entityCounts.urlCount),
        },
        "inputType": report.inputType,
        "language": report.language,
        "maskedFindingCategories": clean_cats,
        "ocrUsed": bool(report.ocrUsed),
        "reportId": clean_id,
        "riskScore": int(report.riskScore),
        "ruleIds": clean_rule_ids,
        "scamCategoryKey": clean_cat,
        "scanTimestamp": clean_ts,
        "schemaVersion": "scam-kavach.evidence-report.v1",
        "severity": report.severity,
        "urlDigests": clean_url_digests,
        "verdict": report.verdict,
    }


def serialize_canonical_json(report: CanonicalEvidenceReport) -> str:
    normalized = normalize_canonical_report(report)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_canonical_digest_response(report: CanonicalEvidenceReport) -> CanonicalDigestResponse:
    canonical_json = serialize_canonical_json(report)
    digest_hex = "0x" + hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    calldata = "0x" + ANCHOR_EVIDENCE_SELECTOR + digest_hex[2:]
    return CanonicalDigestResponse(
        schemaVersion="scam-kavach.evidence-report.v1",
        canonicalJson=canonical_json,
        sha256Digest=digest_hex,
        onChainPayloadBytes=32,
        contractCalldata=calldata,
        privacyGuarantee=ON_CHAIN_PRIVACY_NOTE,
    )


# ---------------------------------------------------------------------------
# ABI Encoding / Decoding & Polygon Amoy JSON-RPC Client
# ---------------------------------------------------------------------------
def encode_verify_calldata(digest_hex: str) -> str:
    clean = digest_hex.lower()
    if not BYTES32_HEX_RE.match(clean):
        raise ValueError("Invalid bytes32 digest.")
    return "0x" + VERIFY_EVIDENCE_SELECTOR + clean[2:]


def encode_anchor_calldata(digest_hex: str) -> str:
    clean = digest_hex.lower()
    if not BYTES32_HEX_RE.match(clean):
        raise ValueError("Invalid bytes32 digest.")
    return "0x" + ANCHOR_EVIDENCE_SELECTOR + clean[2:]


def decode_verify_result(raw_hex: str) -> tuple[bool, str | None, int | None, int | None]:
    """Decode ABI output of `verifyEvidence(bytes32)` -> (bool, address, uint64, uint64)."""
    clean = raw_hex[2:] if raw_hex.startswith("0x") else raw_hex
    if len(clean) < 256:
        raise ValueError("Malformed ABI return payload from verifyEvidence.")
    anchored = int(clean[0:64], 16) != 0
    addr_hex = "0x" + clean[88:128].lower()
    ts = int(clean[128:192], 16)
    blk = int(clean[192:256], 16)
    if not anchored:
        return False, None, None, None
    return True, addr_hex, ts, blk


def build_explorer_tx_url(tx_hash: str | None, explorer_base: str = POLYGON_AMOY_DEFAULT_EXPLORER) -> str | None:
    if not tx_hash or not TX_HASH_RE.match(tx_hash):
        return None
    normalized_base = explorer_base.strip().rstrip("/")
    # Strictly lock explorer links to Polygon Amoy testnet; never emit mainnet links.
    if normalized_base != POLYGON_AMOY_DEFAULT_EXPLORER:
        normalized_base = POLYGON_AMOY_DEFAULT_EXPLORER
    return f"{normalized_base}/tx/{tx_hash}"


def _valid_contract_address(addr: str | None) -> str | None:
    if not addr:
        return None
    clean = addr.strip()
    if not ADDRESS_RE.match(clean):
        return None
    # Reject zero/burn address and low EVM precompile addresses (< 0x0100)
    if int(clean, 16) < 0x100:
        return None
    return clean


def _valid_rpc_url(url: str | None) -> str | None:
    if not url:
        return None
    clean = url.strip()
    if clean.startswith("https://") or clean.startswith("http://localhost") or clean.startswith("http://127.0.0.1"):
        return clean
    return None


@dataclass
class AmoyRuntimeConfig:
    rpc_url: str | None
    contract_address: str | None
    signer_private_key: str | None
    chain_id: int
    explorer_base_url: str


def resolve_amoy_config(settings: Settings) -> AmoyRuntimeConfig:
    chain_id = settings.polygon_amoy_chain_id
    if chain_id != POLYGON_AMOY_CHAIN_ID:
        chain_id = POLYGON_AMOY_CHAIN_ID  # Hard lock to Polygon Amoy testnet only.

    rpc = _valid_rpc_url(settings.polygon_amoy_rpc_url)
    contract = _valid_contract_address(settings.polygon_amoy_contract_address)
    raw_pk = (settings.polygon_amoy_signer_private_key or "").strip()
    pk = raw_pk if PRIVATE_KEY_RE.match(raw_pk) else None

    return AmoyRuntimeConfig(
        rpc_url=rpc,
        contract_address=contract,
        signer_private_key=pk,
        chain_id=chain_id,
        explorer_base_url=settings.polygon_amoy_explorer_base_url or POLYGON_AMOY_DEFAULT_EXPLORER,
    )


def get_blockchain_status(settings: Settings) -> BlockchainStatusResponse:
    cfg = resolve_amoy_config(settings)
    rpc_ready = cfg.rpc_url is not None
    contract_ready = cfg.contract_address is not None
    signer_ready = cfg.signer_private_key is not None and rpc_ready and contract_ready

    if signer_ready:
        anchor_mode = "server_signer"
        verify_mode = "backend_rpc"
    elif contract_ready:
        anchor_mode = "wallet_only"
        verify_mode = "backend_rpc" if rpc_ready else "wallet_rpc"
    else:
        anchor_mode = "unconfigured"
        verify_mode = "unconfigured"

    return BlockchainStatusResponse(
        network=POLYGON_AMOY_NETWORK_NAME,
        chainId=cfg.chain_id,
        rpcConfigured=rpc_ready,
        contractAddress=cfg.contract_address,
        serverSignerConfigured=signer_ready,
        anchorMode=anchor_mode,  # type: ignore[arg-type]
        verifyMode=verify_mode,  # type: ignore[arg-type]
        explorerBaseUrl=cfg.explorer_base_url.rstrip("/"),
        anchorCalldataSelector="0x" + ANCHOR_EVIDENCE_SELECTOR,
        verifyCalldataSelector="0x" + VERIFY_EVIDENCE_SELECTOR,
        integrityDisclaimer=INTEGRITY_NOTE,
    )


async def _rpc_call(
    client: httpx.AsyncClient,
    rpc_url: str,
    method: str,
    params: list[Any],
) -> Any:
    resp = await client.post(
        rpc_url,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        headers={"Content-Type": "application/json"},
    )
    resp.raise_for_status()
    payload = resp.json()
    if "error" in payload and payload["error"]:
        msg = str(payload["error"].get("message", "JSON-RPC error"))
        raise RuntimeError(msg)
    return payload.get("result")


async def verify_digest_on_chain(
    *,
    recomputed_digest: str,
    expected_digest: str | None,
    tx_hash: str | None,
    settings: Settings,
    transport: httpx.AsyncBaseTransport | None = None,
) -> BlockchainVerifyResponse:
    cfg = resolve_amoy_config(settings)
    clean_recomputed = recomputed_digest.lower()

    # Check local digest tampering/mismatch immediately if an original digest is supplied.
    if expected_digest is not None:
        clean_expected = expected_digest.lower()
        if clean_recomputed != clean_expected:
            return BlockchainVerifyResponse(
                status="MISMATCH",
                verified=False,
                recomputedDigest=clean_recomputed,
                expectedDigest=clean_expected,
                network=POLYGON_AMOY_NETWORK_NAME,
                chainId=cfg.chain_id,
                contractAddress=cfg.contract_address,
                txHash=tx_hash if tx_hash and TX_HASH_RE.match(tx_hash) else None,
                explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                headline=LocalizedText(
                    en="Evidence Digest Mismatch — Report Modified",
                    hi="साक्ष्य हैश मेल नहीं खाया — रिपोर्ट बदली गई है",
                ),
                explanation=LocalizedText(
                    en=(
                        f"The digest recomputed from the current report ({clean_recomputed[:14]}…) does not match "
                        f"the originally anchored digest ({clean_expected[:14]}…)."
                    ),
                    hi=(
                        f"वर्तमान रिपोर्ट से बना नया हैश ({clean_recomputed[:14]}…) मूल रूप से दर्ज हैश "
                        f"({clean_expected[:14]}…) से मेल नहीं खाता।"
                    ),
                ),
                integrityDisclaimer=INTEGRITY_NOTE,
            )

    if not cfg.rpc_url or not cfg.contract_address:
        return BlockchainVerifyResponse(
            status="VERIFICATION_UNAVAILABLE",
            verified=False,
            recomputedDigest=clean_recomputed,
            expectedDigest=expected_digest.lower() if expected_digest else None,
            network=POLYGON_AMOY_NETWORK_NAME,
            chainId=cfg.chain_id,
            contractAddress=cfg.contract_address,
            headline=LocalizedText(
                en="On-Chain Verification Unavailable (RPC / Contract Not Configured)",
                hi="ऑन-चेन सत्यापन उपलब्ध नहीं (Amoy RPC / कॉन्ट्रैक्ट सेट नहीं)",
            ),
            explanation=LocalizedText(
                en="Polygon Amoy RPC endpoint or contract address is not configured on the backend. Connect an Amoy browser wallet or configure env variables to query the chain.",
                hi="बैकएंड पर Polygon Amoy RPC या कॉन्ट्रैक्ट पता कॉन्फ़िगर नहीं है। जाँच के लिए ब्राउज़र में Amoy वॉलेट या सर्वर एनवायरनमेंट सेटअप आवश्यक है।",
            ),
            integrityDisclaimer=INTEGRITY_NOTE,
        )

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(12.0),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            chain_hex = await _rpc_call(client, cfg.rpc_url, "eth_chainId", [])
            if not isinstance(chain_hex, str) or int(chain_hex, 16) != POLYGON_AMOY_CHAIN_ID:
                raise RuntimeError("RPC endpoint does not match Polygon Amoy (80002).")

            # If a tx_hash was supplied, inspect its receipt strictly against cfg.contract_address.
            if tx_hash and TX_HASH_RE.match(tx_hash):
                receipt = await _rpc_call(client, cfg.rpc_url, "eth_getTransactionReceipt", [tx_hash])
                if not isinstance(receipt, dict):
                    return BlockchainVerifyResponse(
                        status="NOT_ANCHORED",
                        verified=False,
                        recomputedDigest=clean_recomputed,
                        expectedDigest=expected_digest.lower() if expected_digest else None,
                        network=POLYGON_AMOY_NETWORK_NAME,
                        chainId=cfg.chain_id,
                        contractAddress=cfg.contract_address,
                        txHash=tx_hash,
                        explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                        headline=LocalizedText(
                            en="Transaction Receipt Not Found on Polygon Amoy",
                            hi="Polygon Amoy पर इस लेनदेन की पुष्टि रसीद नहीं मिली",
                        ),
                        explanation=LocalizedText(
                            en="The referenced Amoy transaction is pending, invalid, or does not yet have a mined confirmation receipt.",
                            hi="संदर्भित Amoy लेनदेन अभी लंबित है या उसकी पुष्टि रसीद उपलब्ध नहीं है।",
                        ),
                        integrityDisclaimer=INTEGRITY_NOTE,
                    )

                block_hex = receipt.get("blockNumber")
                if not isinstance(block_hex, str) or not block_hex.strip():
                    return BlockchainVerifyResponse(
                        status="NOT_ANCHORED",
                        verified=False,
                        recomputedDigest=clean_recomputed,
                        expectedDigest=expected_digest.lower() if expected_digest else None,
                        network=POLYGON_AMOY_NETWORK_NAME,
                        chainId=cfg.chain_id,
                        contractAddress=cfg.contract_address,
                        txHash=tx_hash,
                        explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                        headline=LocalizedText(
                            en="Transaction Receipt Pending or Incomplete",
                            hi="लेनदेन पुष्टि रसीद अभी लंबित या अपूर्ण है",
                        ),
                        explanation=LocalizedText(
                            en="The referenced Amoy transaction does not yet carry a mined block confirmation receipt.",
                            hi="संदर्भित Amoy लेनदेन में अभी माइन किया गया ब्लॉक नंबर रसीद उपलब्ध नहीं है।",
                        ),
                        integrityDisclaimer=INTEGRITY_NOTE,
                    )

                if str(receipt.get("status", "")).lower() != "0x1":
                    return BlockchainVerifyResponse(
                        status="NOT_ANCHORED",
                        verified=False,
                        recomputedDigest=clean_recomputed,
                        expectedDigest=expected_digest.lower() if expected_digest else None,
                        network=POLYGON_AMOY_NETWORK_NAME,
                        chainId=cfg.chain_id,
                        contractAddress=cfg.contract_address,
                        txHash=tx_hash,
                        explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                        headline=LocalizedText(
                            en="Transaction Did Not Succeed On-Chain",
                            hi="यह लेनदेन ब्लॉकचेन पर सफल नहीं हुआ",
                        ),
                        explanation=LocalizedText(
                            en="The referenced Amoy transaction was reverted or pending and did not confirm status 0x1.",
                            hi="संदर्भित Amoy लेनदेन विफल या लंबित रहा और इसकी पुष्टि (status 0x1) नहीं हुई।",
                        ),
                        integrityDisclaimer=INTEGRITY_NOTE,
                    )

                receipt_to = receipt.get("to")
                if not isinstance(receipt_to, str) or receipt_to.lower() != cfg.contract_address.lower():
                    return BlockchainVerifyResponse(
                        status="MISMATCH",
                        verified=False,
                        recomputedDigest=clean_recomputed,
                        expectedDigest=expected_digest.lower() if expected_digest else None,
                        network=POLYGON_AMOY_NETWORK_NAME,
                        chainId=cfg.chain_id,
                        contractAddress=cfg.contract_address,
                        txHash=tx_hash,
                        explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                        headline=LocalizedText(
                            en="Transaction Target Contract Mismatch",
                            hi="लेनदेन लक्षित कॉन्ट्रैक्ट से मेल नहीं खाता",
                        ),
                        explanation=LocalizedText(
                            en="The supplied transaction hash did not target the configured SCAM KAVACH registry contract address.",
                            hi="दिया गया लेनदेन हैश कॉन्फ़िगर किए गए SCAM KAVACH रजिस्ट्री कॉन्ट्रैक्ट पते पर नहीं भेजा गया था।",
                        ),
                        integrityDisclaimer=INTEGRITY_NOTE,
                    )

                contract_lower = cfg.contract_address.lower()
                has_matching_anchor_log = False
                for log in receipt.get("logs") or []:
                    if not isinstance(log, dict):
                        continue
                    log_addr = log.get("address")
                    if not isinstance(log_addr, str) or log_addr.lower() != contract_lower:
                        continue
                    topics = log.get("topics") or []
                    if (
                        isinstance(topics, list)
                        and len(topics) >= 2
                        and isinstance(topics[0], str)
                        and topics[0].lower() == EVIDENCE_ANCHORED_TOPIC0
                        and isinstance(topics[1], str)
                    ):
                        logged_hash = topics[1].lower()
                        if logged_hash == clean_recomputed:
                            has_matching_anchor_log = True
                        else:
                            return BlockchainVerifyResponse(
                                status="MISMATCH",
                                verified=False,
                                recomputedDigest=clean_recomputed,
                                expectedDigest=logged_hash,
                                network=POLYGON_AMOY_NETWORK_NAME,
                                chainId=cfg.chain_id,
                                contractAddress=cfg.contract_address,
                                txHash=tx_hash,
                                explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                                headline=LocalizedText(
                                    en="Evidence Digest Mismatch Against On-Chain Transaction",
                                    hi="रिपोर्ट हैश ऑन-चेन लेनदेन से मेल नहीं खाया",
                                ),
                                explanation=LocalizedText(
                                    en="The transaction receipt anchored a different report digest than the one recomputed from this report.",
                                    hi="इस लेनदेन में दर्ज हैश वर्तमान रिपोर्ट के दोबारा निकाले गए हैश से अलग है।",
                                ),
                                integrityDisclaimer=INTEGRITY_NOTE,
                            )

                if not has_matching_anchor_log:
                    return BlockchainVerifyResponse(
                        status="MISMATCH",
                        verified=False,
                        recomputedDigest=clean_recomputed,
                        expectedDigest=expected_digest.lower() if expected_digest else None,
                        network=POLYGON_AMOY_NETWORK_NAME,
                        chainId=cfg.chain_id,
                        contractAddress=cfg.contract_address,
                        txHash=tx_hash,
                        explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                        headline=LocalizedText(
                            en="Transaction Receipt Missing Matching EvidenceAnchored Event",
                            hi="लेनदेन रसीद में मान्य EvidenceAnchored इवेंट नहीं मिला",
                        ),
                        explanation=LocalizedText(
                            en="The supplied transaction receipt did not emit a matching EvidenceAnchored event for this digest from the SCAM KAVACH registry contract.",
                            hi="इस लेनदेन की रसीद में वर्तमान रिपोर्ट हैश के लिए SCAM KAVACH कॉन्ट्रैक्ट से कोई मान्य EvidenceAnchored इवेंट नहीं मिला।",
                        ),
                        integrityDisclaimer=INTEGRITY_NOTE,
                    )

            calldata = encode_verify_calldata(clean_recomputed)
            raw_res = await _rpc_call(
                client,
                cfg.rpc_url,
                "eth_call",
                [{"to": cfg.contract_address, "data": calldata}, "latest"],
            )
            if not isinstance(raw_res, str):
                raise RuntimeError("Empty response from eth_call.")

            anchored, submitter, anchored_at, block_number = decode_verify_result(raw_res)
            if anchored:
                return BlockchainVerifyResponse(
                    status="VERIFIED",
                    verified=True,
                    recomputedDigest=clean_recomputed,
                    expectedDigest=clean_recomputed,
                    network=POLYGON_AMOY_NETWORK_NAME,
                    chainId=cfg.chain_id,
                    contractAddress=cfg.contract_address,
                    txHash=tx_hash if tx_hash and TX_HASH_RE.match(tx_hash) else None,
                    explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                    submitter=submitter,
                    anchoredAt=anchored_at,
                    blockNumber=block_number,
                    headline=LocalizedText(
                        en="Report Integrity Verified on Polygon Amoy",
                        hi="Polygon Amoy पर रिपोर्ट अखंडता सत्यापित",
                    ),
                    explanation=LocalizedText(
                        en="The recomputed SHA-256 digest matches the timestamped digest recorded in the Polygon Amoy registry contract.",
                        hi="इस रिपोर्ट का दोबारा निकाला गया SHA-256 हैश Polygon Amoy कॉन्ट्रैक्ट में दर्ज हैश से पूरी तरह मेल खाता है।",
                    ),
                    integrityDisclaimer=INTEGRITY_NOTE,
                )

            return BlockchainVerifyResponse(
                status="NOT_ANCHORED",
                verified=False,
                recomputedDigest=clean_recomputed,
                expectedDigest=expected_digest.lower() if expected_digest else None,
                network=POLYGON_AMOY_NETWORK_NAME,
                chainId=cfg.chain_id,
                contractAddress=cfg.contract_address,
                headline=LocalizedText(
                    en="Digest Not Anchored on Polygon Amoy",
                    hi="यह हैश Polygon Amoy पर अभी दर्ज नहीं है",
                ),
                explanation=LocalizedText(
                    en="No matching digest was found in the Amoy registry contract yet. Anchor it after explicit review if needed.",
                    hi="Amoy कॉन्ट्रैक्ट में अभी तक यह हैश नहीं मिला। आवश्यक होने पर समीक्षा के बाद इसे एंकर करें।",
                ),
                integrityDisclaimer=INTEGRITY_NOTE,
            )
    except Exception:
        return BlockchainVerifyResponse(
            status="VERIFICATION_UNAVAILABLE",
            verified=False,
            recomputedDigest=clean_recomputed,
            expectedDigest=expected_digest.lower() if expected_digest else None,
            network=POLYGON_AMOY_NETWORK_NAME,
            chainId=cfg.chain_id,
            contractAddress=cfg.contract_address,
            headline=LocalizedText(
                en="Blockchain Verification Temporarily Unavailable",
                hi="ब्लॉकचेन सत्यापन अस्थायी रूप से अनुपलब्ध",
            ),
            explanation=LocalizedText(
                en="Unable to complete verification against the Polygon Amoy RPC node. Normal scam analysis remains unaffected.",
                hi="Polygon Amoy RPC से संपर्क पूरा नहीं हो सका। सामान्य स्कैम जाँच बिना बाधा के काम कर रही है।",
            ),
            integrityDisclaimer=INTEGRITY_NOTE,
        )


async def anchor_digest_on_chain(
    *,
    digest_hex: str,
    user_consent: bool,
    privacy_acknowledged: bool,
    settings: Settings,
    transport: httpx.AsyncBaseTransport | None = None,
    receipt_poll_attempts: int = 12,
    receipt_poll_delay_s: float = 1.5,
) -> BlockchainAnchorResponse:
    """
    Anchor a verified 32-byte digest via configured server-side Amoy signer.
    Never claims success without confirmed receipt status == '0x1'.
    If server signer env vars are absent, fails safely with status='wallet_required' or 'not_configured'.
    """
    clean_digest = digest_hex.lower()
    cfg = resolve_amoy_config(settings)

    if not user_consent or not privacy_acknowledged:
        return BlockchainAnchorResponse(
            status="consent_required",
            anchored=False,
            digest=clean_digest,
            network=POLYGON_AMOY_NETWORK_NAME,
            chainId=cfg.chain_id,
            contractAddress=cfg.contract_address,
            message=LocalizedText(
                en="Explicit user consent and privacy confirmation are required before any blockchain write.",
                hi="ब्लॉकचेन पर कोई भी विवरण लिखने से पहले आपकी स्पष्ट सहमति और गोपनीयता पुष्टि अनिवार्य है।",
            ),
            integrityDisclaimer=INTEGRITY_NOTE,
        )

    if not cfg.contract_address:
        return BlockchainAnchorResponse(
            status="not_configured",
            anchored=False,
            digest=clean_digest,
            network=POLYGON_AMOY_NETWORK_NAME,
            chainId=cfg.chain_id,
            contractAddress=None,
            message=LocalizedText(
                en="Polygon Amoy contract address is not configured yet. Configure deployment settings before anchoring.",
                hi="Polygon Amoy कॉन्ट्रैक्ट पता अभी कॉन्फ़िगर नहीं है। एंकर करने से पहले सेटअप पूरा करें।",
            ),
            integrityDisclaimer=INTEGRITY_NOTE,
        )

    if not cfg.rpc_url or not cfg.signer_private_key:
        return BlockchainAnchorResponse(
            status="wallet_required",
            anchored=False,
            digest=clean_digest,
            network=POLYGON_AMOY_NETWORK_NAME,
            chainId=cfg.chain_id,
            contractAddress=cfg.contract_address,
            calldata=encode_anchor_calldata(clean_digest),
            message=LocalizedText(
                en="Server-side signer is not configured; connect your Polygon Amoy wallet in the browser to sign and anchor this digest.",
                hi="सर्वर साइनर सेट नहीं है; ब्राउज़र में अपना Polygon Amoy वॉलेट जोड़कर हस्ताक्षर करें।",
            ),
            integrityDisclaimer=INTEGRITY_NOTE,
        )

    try:
        from_address = derive_eth_address(cfg.signer_private_key)
        anchor_calldata = encode_anchor_calldata(clean_digest)

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(15.0),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            chain_hex = await _rpc_call(client, cfg.rpc_url, "eth_chainId", [])
            if not isinstance(chain_hex, str) or int(chain_hex, 16) != POLYGON_AMOY_CHAIN_ID:
                raise RuntimeError("RPC chain ID is not Polygon Amoy (80002).")

            # Duplicate guard before spending testnet gas
            existing_hex = await _rpc_call(
                client,
                cfg.rpc_url,
                "eth_call",
                [{"to": cfg.contract_address, "data": encode_verify_calldata(clean_digest)}, "latest"],
            )
            if isinstance(existing_hex, str) and len(existing_hex) >= 258:
                anchored, submitter, anchored_at, block_number = decode_verify_result(existing_hex)
                if anchored:
                    return BlockchainAnchorResponse(
                        status="already_anchored",
                        anchored=True,
                        digest=clean_digest,
                        network=POLYGON_AMOY_NETWORK_NAME,
                        chainId=cfg.chain_id,
                        contractAddress=cfg.contract_address,
                        submitter=submitter,
                        anchoredAt=anchored_at,
                        blockNumber=block_number,
                        message=LocalizedText(
                            en="This exact report digest is already anchored on Polygon Amoy.",
                            hi="इस रिपोर्ट का ठीक यही हैश पहले से Polygon Amoy पर दर्ज है।",
                        ),
                        integrityDisclaimer=INTEGRITY_NOTE,
                    )

            nonce_hex = await _rpc_call(client, cfg.rpc_url, "eth_getTransactionCount", [from_address, "pending"])
            gas_price_hex = await _rpc_call(client, cfg.rpc_url, "eth_gasPrice", [])
            nonce = int(nonce_hex, 16)
            raw_gas_price = int(gas_price_hex, 16)
            gas_price = int(raw_gas_price * 1.15)
            if gas_price <= 0 or gas_price > MAX_AMOY_GAS_PRICE_WEI:
                raise RuntimeError("RPC returned an unsafe or invalid gas price.")
            gas_limit = 90000

            signed_raw = sign_eip155_legacy_tx(
                nonce=nonce,
                gas_price_wei=gas_price,
                gas_limit=gas_limit,
                to_address=cfg.contract_address,
                data_bytes=bytes.fromhex(anchor_calldata[2:]),
                chain_id=POLYGON_AMOY_CHAIN_ID,
                private_key_hex=cfg.signer_private_key,
            )

            tx_hash = await _rpc_call(client, cfg.rpc_url, "eth_sendRawTransaction", ["0x" + signed_raw.hex()])
            if not isinstance(tx_hash, str) or not TX_HASH_RE.match(tx_hash):
                return BlockchainAnchorResponse(
                    status="failed",
                    anchored=False,
                    digest=clean_digest,
                    network=POLYGON_AMOY_NETWORK_NAME,
                    chainId=cfg.chain_id,
                    contractAddress=cfg.contract_address,
                    message=LocalizedText(
                        en="RPC node did not return a valid transaction hash; anchoring was not confirmed.",
                        hi="RPC नोड ने मान्य ट्रांज़ैक्शन हैश नहीं लौटाया; एंकरिंग की पुष्टि नहीं हुई।",
                    ),
                    integrityDisclaimer=INTEGRITY_NOTE,
                )

            receipt: dict[str, Any] | None = None
            deadline = time.monotonic() + (receipt_poll_attempts * receipt_poll_delay_s)
            for attempt in range(max(1, receipt_poll_attempts)):
                cand = await _rpc_call(client, cfg.rpc_url, "eth_getTransactionReceipt", [tx_hash])
                if isinstance(cand, dict) and cand.get("blockNumber"):
                    receipt = cand
                    break
                if attempt + 1 < receipt_poll_attempts and time.monotonic() < deadline:
                    await asyncio.sleep(receipt_poll_delay_s)

            receipt_to = receipt.get("to") if receipt else None
            if (
                not receipt
                or receipt.get("status") != "0x1"
                or (isinstance(receipt_to, str) and receipt_to.lower() != cfg.contract_address.lower())
            ):
                return BlockchainAnchorResponse(
                    status="failed",
                    anchored=False,
                    digest=clean_digest,
                    network=POLYGON_AMOY_NETWORK_NAME,
                    chainId=cfg.chain_id,
                    contractAddress=cfg.contract_address,
                    txHash=tx_hash,
                    explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                    message=LocalizedText(
                        en="Transaction was submitted, but confirmation receipt failed or did not confirm success (status 0x1).",
                        hi="लेनदेन भेजा गया लेकिन उसकी सफल पुष्टि रसीद (status 0x1) प्राप्त नहीं हुई।",
                    ),
                    integrityDisclaimer=INTEGRITY_NOTE,
                )

            block_num = int(str(receipt["blockNumber"]), 16)
            return BlockchainAnchorResponse(
                status="anchored",
                anchored=True,
                digest=clean_digest,
                network=POLYGON_AMOY_NETWORK_NAME,
                chainId=cfg.chain_id,
                contractAddress=cfg.contract_address,
                txHash=tx_hash,
                explorerUrl=build_explorer_tx_url(tx_hash, cfg.explorer_base_url),
                submitter=from_address,
                blockNumber=block_num,
                message=LocalizedText(
                    en="Report SHA-256 digest confirmed on Polygon Amoy Testnet.",
                    hi="रिपोर्ट का SHA-256 हैश Polygon Amoy टेस्टनेट पर सफलतापूर्वक दर्ज हुआ।",
                ),
                integrityDisclaimer=INTEGRITY_NOTE,
            )
    except Exception:
        return BlockchainAnchorResponse(
            status="unavailable",
            anchored=False,
            digest=clean_digest,
            network=POLYGON_AMOY_NETWORK_NAME,
            chainId=cfg.chain_id,
            contractAddress=cfg.contract_address,
            message=LocalizedText(
                en="Polygon Amoy RPC request failed or timed out; evidence was not anchored.",
                hi="Polygon Amoy नेटवर्क से संपर्क विफल रहा; साक्ष्य दर्ज नहीं किया जा सका।",
            ),
            integrityDisclaimer=INTEGRITY_NOTE,
        )


# ---------------------------------------------------------------------------
# Privacy v2 Keyed HMAC-SHA256 Commitments (scam-kavach.evidence-report.v2)
# ---------------------------------------------------------------------------

SCHEMA_VERSION_V2 = "scam-kavach.evidence-report.v2"
V2_DOMAIN_META = "SCAM_KAVACH_V2_META"
V2_DOMAIN_URLS = "SCAM_KAVACH_V2_URLS"
V2_DOMAIN_FINDINGS = "SCAM_KAVACH_V2_FINDINGS"
V2_DOMAIN_ENTITIES = "SCAM_KAVACH_V2_ENTITIES"
V2_DOMAIN_DRAFT = "SCAM_KAVACH_V2_DRAFT"
V2_DOMAIN_ANCHOR = "SCAM_KAVACH_V2_ANCHOR"
V2_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

V2_PRIVACY_GUARANTEE = LocalizedText(
    en=(
        "Privacy v2 uses a secret 256-bit off-chain commitment key and CSRNG nonce with domain-separated HMAC-SHA256. "
        "Unsalted URL digests, draft hashes, timestamps, rules, and PII never enter canonical envelopes or Polygon Amoy calldata. "
        "Keep your exported private v2 bundle offline: anyone with your bundle's commitmentKey can verify its contents."
    ),
    hi=(
        "प्राइवेसी v2 ऑफ-चेन 256-बिट सीक्रेट कमिटमेंट कुंजी, CSRNG नॉन्स और डोमेन-पृथक HMAC-SHA256 का उपयोग करता है। "
        "बिना सॉल्ट वाले URL हैश, ड्राफ्ट हैश, टाइमस्टैम्प, नियम या व्यक्तिगत डेटा ब्लॉकचेन कॉलडेटा में नहीं जाते। "
        "निर्यात किए गए निजी v2 बंडल को सुरक्षित रखें; commitmentKey वाला व्यक्ति उसकी सामग्री सत्यापित कर सकता है।"
    ),
)


def _clean_v2_string(value: str) -> str:
    cleaned = V2_CONTROL_CHARS_RE.sub("", value or "")
    return unicodedata.normalize("NFC", cleaned)


def _normalize_v2_sorted_list(items: list[str]) -> list[str]:
    unique = {
        _clean_v2_string(item).strip()
        for item in items
        if _clean_v2_string(item).strip()
    }
    return sorted(unique)


def _parse_nonzero_bytes32(hex_value: str, label: str) -> tuple[str, bytes]:
    clean = (hex_value or "").strip().lower()
    if not re.match(r"^0x[0-9a-f]{64}$", clean) or clean == ZERO_BYTES32_HEX:
        raise ValueError(f"{label} must be a valid non-zero 32-byte 0x hex string.")
    return clean, bytes.fromhex(clean[2:])


def generate_v2_secrets() -> V2EphemeralSecrets:
    """Generate non-zero 256-bit CSRNG nonce and blinding key for a v2 evidence bundle."""
    while True:
        nonce_bytes = secrets.token_bytes(32)
        key_bytes = secrets.token_bytes(32)
        if any(nonce_bytes) and any(key_bytes) and nonce_bytes != key_bytes:
            return V2EphemeralSecrets(
                bundleNonce="0x" + nonce_bytes.hex(),
                commitmentKey="0x" + key_bytes.hex(),
            )


def _serialize_v2_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _hmac_sha256_domain(
    key_bytes: bytes,
    domain_tag: str,
    bundle_nonce: str,
    canonical_payload: str,
) -> str:
    msg = f"{domain_tag}|{bundle_nonce}|{canonical_payload}".encode("utf-8")
    return "0x" + hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


def normalize_v2_snapshot(snapshot: CanonicalEvidenceSnapshotV2) -> dict[str, Any]:
    """Normalize every evidence field deterministically without dropping fields."""
    urls = _normalize_v2_sorted_list(snapshot.urls)
    phones = _normalize_v2_sorted_list(snapshot.phoneNumbers)
    upis = _normalize_v2_sorted_list(snapshot.upiIds)
    rule_ids = _normalize_v2_sorted_list(snapshot.ruleIds)
    rule_hits = _normalize_v2_sorted_list(snapshot.ruleHitsSummary)
    categories = _normalize_v2_sorted_list(snapshot.annotationCategories)
    phrases = _normalize_v2_sorted_list(snapshot.findingPhrases)
    qr_payloads = _normalize_v2_sorted_list(snapshot.qrPayloads)

    return {
        "schemaVersion": SCHEMA_VERSION_V2,
        "reportId": _clean_v2_string(snapshot.reportId).strip(),
        "scanTimestamp": _clean_v2_string(snapshot.scanTimestamp).strip(),
        "language": snapshot.language,
        "inputType": snapshot.inputType,
        "verdict": snapshot.verdict,
        "severity": snapshot.severity,
        "riskScore": int(snapshot.riskScore),
        "scamCategoryKey": _clean_v2_string(snapshot.scamCategoryKey).strip(),
        "privacyMode": snapshot.privacyMode,
        "submittedText": _clean_v2_string(snapshot.submittedText),
        "urls": urls,
        "phoneNumbers": phones,
        "upiIds": upis,
        "ruleIds": rule_ids,
        "ruleHitsSummary": rule_hits,
        "annotationCategories": categories,
        "findingPhrases": phrases,
        "entityCounts": {
            "urlCount": max(int(snapshot.entityCounts.urlCount), len(urls)),
            "maskedPhoneCount": max(int(snapshot.entityCounts.maskedPhoneCount), len(phones)),
            "maskedUpiCount": max(int(snapshot.entityCounts.maskedUpiCount), len(upis)),
        },
        "ocrUsed": bool(snapshot.ocrUsed),
        "ocrText": _clean_v2_string(snapshot.ocrText),
        "containsPaymentQr": bool(snapshot.containsPaymentQr),
        "qrPayloads": qr_payloads,
        "complaintDraft": _clean_v2_string(snapshot.complaintDraft),
    }


def compute_v2_commitments(
    snapshot: CanonicalEvidenceSnapshotV2,
    bundle_nonce: str,
    commitment_key: str,
) -> tuple[RedactedCanonicalEnvelopeV2, str, str]:
    """Compute domain-separated keyed HMAC-SHA256 sub-commitments and final bytes32 anchorDigest."""
    clean_nonce, _ = _parse_nonzero_bytes32(bundle_nonce, "bundleNonce")
    _, key_bytes = _parse_nonzero_bytes32(commitment_key, "commitmentKey")
    norm = normalize_v2_snapshot(snapshot)

    meta_payload = _serialize_v2_json(
        {
            "schemaVersion": norm["schemaVersion"],
            "reportId": norm["reportId"],
            "scanTimestamp": norm["scanTimestamp"],
            "language": norm["language"],
            "inputType": norm["inputType"],
            "verdict": norm["verdict"],
            "severity": norm["severity"],
            "riskScore": norm["riskScore"],
            "scamCategoryKey": norm["scamCategoryKey"],
            "privacyMode": norm["privacyMode"],
        }
    )
    urls_payload = _serialize_v2_json(
        {
            "urlCount": len(norm["urls"]),
            "urls": norm["urls"],
        }
    )
    findings_payload = _serialize_v2_json(
        {
            "ruleIds": norm["ruleIds"],
            "ruleHitsSummary": norm["ruleHitsSummary"],
            "annotationCategories": norm["annotationCategories"],
            "findingPhrases": norm["findingPhrases"],
        }
    )
    entities_payload = _serialize_v2_json(
        {
            "submittedText": norm["submittedText"],
            "phoneNumbers": norm["phoneNumbers"],
            "upiIds": norm["upiIds"],
            "entityCounts": norm["entityCounts"],
            "ocrUsed": norm["ocrUsed"],
            "ocrText": norm["ocrText"],
            "containsPaymentQr": norm["containsPaymentQr"],
            "qrPayloads": norm["qrPayloads"],
        }
    )
    draft_payload = _serialize_v2_json(
        {
            "complaintDraft": norm["complaintDraft"],
        }
    )

    envelope = RedactedCanonicalEnvelopeV2(
        schemaVersion=SCHEMA_VERSION_V2,
        bundleNonce=clean_nonce,
        metaCommitment=_hmac_sha256_domain(key_bytes, V2_DOMAIN_META, clean_nonce, meta_payload),
        urlsCommitment=_hmac_sha256_domain(key_bytes, V2_DOMAIN_URLS, clean_nonce, urls_payload),
        findingsCommitment=_hmac_sha256_domain(key_bytes, V2_DOMAIN_FINDINGS, clean_nonce, findings_payload),
        entitiesCommitment=_hmac_sha256_domain(key_bytes, V2_DOMAIN_ENTITIES, clean_nonce, entities_payload),
        draftCommitment=_hmac_sha256_domain(key_bytes, V2_DOMAIN_DRAFT, clean_nonce, draft_payload),
    )

    envelope_json = _serialize_v2_json(envelope.model_dump())
    anchor_digest = _hmac_sha256_domain(key_bytes, V2_DOMAIN_ANCHOR, clean_nonce, envelope_json)
    return envelope, envelope_json, anchor_digest


def compute_v2_commitment_response(
    req: CanonicalV2CommitmentRequest,
    *,
    allow_server_secret_generation: bool = True,
) -> CanonicalV2CommitmentResponse:
    """Compute a privacy-preserving v2 commitment package without logging raw inputs or secrets."""
    generated_secrets: V2EphemeralSecrets | None = None
    if req.bundleNonce is None or req.commitmentKey is None:
        if not allow_server_secret_generation:
            raise ValueError(
                "Server-side CSRNG secret generation is disabled in production; supply client-generated bundleNonce and commitmentKey."
            )
        generated_secrets = generate_v2_secrets()
        nonce = generated_secrets.bundleNonce
        key = generated_secrets.commitmentKey
    else:
        nonce = req.bundleNonce
        key = req.commitmentKey

    envelope, envelope_json, anchor_digest = compute_v2_commitments(req.snapshot, nonce, key)
    return CanonicalV2CommitmentResponse(
        schemaVersion=SCHEMA_VERSION_V2,
        redactedCanonicalJson=envelope_json,
        redactedEnvelope=envelope,
        anchorDigest=anchor_digest,
        onChainPayloadBytes=32,
        contractCalldata="0x" + ANCHOR_EVIDENCE_SELECTOR + anchor_digest[2:],
        ephemeralSecrets=generated_secrets if allow_server_secret_generation else None,
        privacyGuarantee=V2_PRIVACY_GUARANTEE,
    )


def verify_v2_bundle_integrity(
    snapshot: CanonicalEvidenceSnapshotV2,
    bundle_nonce: str,
    commitment_key: str,
    expected_anchor_digest: str | None = None,
    expected_envelope: RedactedCanonicalEnvelopeV2 | None = None,
) -> dict[str, Any]:
    """Recompute and constant-time verify a v2 evidence bundle snapshot and secrets."""
    recomputed_env, recomputed_json, recomputed_digest = compute_v2_commitments(
        snapshot,
        bundle_nonce,
        commitment_key,
    )
    mismatched_sections: list[str] = []
    if expected_envelope is not None:
        checks = (
            ("bundleNonce", recomputed_env.bundleNonce, expected_envelope.bundleNonce),
            ("metaCommitment", recomputed_env.metaCommitment, expected_envelope.metaCommitment),
            ("urlsCommitment", recomputed_env.urlsCommitment, expected_envelope.urlsCommitment),
            ("findingsCommitment", recomputed_env.findingsCommitment, expected_envelope.findingsCommitment),
            ("entitiesCommitment", recomputed_env.entitiesCommitment, expected_envelope.entitiesCommitment),
            ("draftCommitment", recomputed_env.draftCommitment, expected_envelope.draftCommitment),
        )
        for field_name, got_val, exp_val in checks:
            if not hmac.compare_digest(got_val.lower(), exp_val.lower()):
                mismatched_sections.append(field_name)

    digest_matches = True
    if expected_anchor_digest is not None:
        clean_expected, _ = _parse_nonzero_bytes32(expected_anchor_digest, "expectedAnchorDigest")
        digest_matches = hmac.compare_digest(recomputed_digest.lower(), clean_expected)
        if not digest_matches and "anchorDigest" not in mismatched_sections:
            mismatched_sections.append("anchorDigest")

    return {
        "matched": digest_matches and len(mismatched_sections) == 0,
        "recomputedAnchorDigest": recomputed_digest,
        "recomputedEnvelope": recomputed_env,
        "recomputedCanonicalJson": recomputed_json,
        "mismatchedSections": mismatched_sections,
    }
