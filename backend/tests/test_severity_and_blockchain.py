import asyncio
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.blockchain_evidence import (
    ANCHOR_EVIDENCE_SELECTOR,
    EVIDENCE_ANCHORED_TOPIC0,
    VERIFY_EVIDENCE_SELECTOR,
    anchor_digest_on_chain,
    compute_canonical_digest_response,
    compute_v2_commitment_response,
    compute_v2_commitments,
    derive_eth_address,
    generate_v2_secrets,
    keccak256,
    verify_digest_on_chain,
    verify_v2_bundle_integrity,
)
from app.core.pipeline import run_analysis_pipeline
from app.core.risk_severity import compute_risk_severity
from app.db.history_store import HistoryStore
from app.main import create_app
from app.schemas.scan import (
    CanonicalEntityCounts,
    CanonicalEvidenceReport,
    CanonicalEvidenceSnapshotV2,
    CanonicalV2CommitmentRequest,
    EvidenceAssessment,
    LocalizedText,
    MlClassificationStatus,
    MlSubModelResult,
    RuleHit,
    ScanRequest,
    ScanResult,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
REAL_ARTIFACTS = REPO_ROOT / "backend" / "ml" / "artifacts"
EVAL_DATASET = Path(__file__).resolve().parent / "eval_dataset.json"
CONTRACT_PATH = REPO_ROOT / "contracts" / "ScamKavachEvidenceRegistry.sol"


def _make_client(tmp_path: Path, **overrides) -> TestClient:
    settings = Settings(
        sqlite_db_path=str(tmp_path / "sev_chain_test.db"),
        ml_artifacts_dir=str(REAL_ARTIFACTS),
        **overrides,
    )
    return TestClient(create_app(settings))


def _sample_canonical_report(**changes) -> CanonicalEvidenceReport:
    base = dict(
        reportId="scan-vector-001",
        scanTimestamp="2026-11-28T03:00:00Z",
        language="en",
        inputType="mixed",
        verdict="DANGEROUS",
        severity="HIGH",
        riskScore=68,
        scamCategoryKey="fake_kyc",
        ruleIds=["url-brand-impersonation", "otp-credential-ask"],
        maskedFindingCategories=["fake_domain", "otp_request"],
        urlDigests=["0x" + "a" * 64],
        entityCounts=CanonicalEntityCounts(urlCount=1, maskedPhoneCount=1, maskedUpiCount=0),
        ocrUsed=False,
        containsPaymentQr=False,
        complaintDraftSha256="0x" + "b" * 64,
    )
    base.update(changes)
    return CanonicalEvidenceReport(**base)


def test_centralized_severity_mapping_overrides_and_regression(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Safe official check (active ML safe) -> SAFE verdict, 0 score, LOW severity
        safe_resp = client.post(
            "/api/v1/analyze",
            json={"input": "https://rbi.org.in", "language": "en", "saveToHistory": False},
        )
        assert safe_resp.status_code == 200
        safe_body = safe_resp.json()
        assert safe_body["verdict"] == "SAFE"
        assert safe_body["riskScore"] == 0
        assert safe_body["severity"]["level"] == "LOW"
        assert "heuristic" in safe_body["severity"]["scoreCaveat"]["en"].lower()
        assert safe_body["severity"]["label"]["hi"]

        # Mild suspicious link without high-risk override -> MEDIUM severity
        med_resp = client.post(
            "/api/v1/analyze",
            json={"input": "Check https://bit.ly/3xYzDemo", "language": "en", "saveToHistory": False},
        )
        assert med_resp.status_code == 200
        med_body = med_resp.json()
        assert med_body["verdict"] == "SUSPICIOUS"
        assert med_body["severity"]["level"] == "MEDIUM"
        assert med_body["severity"]["overrideTriggered"] is False

        # Single strong OTP rule (score 28, verdict SUSPICIOUS) -> HIGH override
        otp_resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "Share your 6-digit OTP immediately right now to verify.",
                "language": "en",
                "saveToHistory": False,
            },
        )
        assert otp_resp.status_code == 200
        otp_body = otp_resp.json()
        assert otp_body["verdict"] == "SUSPICIOUS"
        assert otp_body["riskScore"] == 28
        assert otp_body["severity"]["level"] == "HIGH"
        assert otp_body["severity"]["overrideTriggered"] is True
        assert "otp-credential-ask" in otp_body["severity"]["overrideRuleIds"]

        # Single strong UPI PIN collect trap (score 38) -> HIGH override
        upi_resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "Aapko cashback mila hai, collect request accept karke UPI PIN enter karo.",
                "language": "hi",
                "saveToHistory": False,
            },
        )
        assert upi_resp.status_code == 200
        assert upi_resp.json()["severity"]["level"] == "HIGH"

        # Single strong brand impersonation URL -> HIGH override
        lookalike_resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "https://paytm-kyc-reward-verify.invalid/wallet",
                "language": "en",
                "saveToHistory": False,
            },
        )
        assert lookalike_resp.status_code == 200
        assert lookalike_resp.json()["severity"]["level"] == "HIGH"
        assert lookalike_resp.json()["severity"]["overrideTriggered"] is True


def test_unknown_unavailable_and_unsupported_script_never_become_low(tmp_path: Path) -> None:
    note = LocalizedText(en="n", hi="n")

    # 1. Benign Devanagari message (0 rules + unsupported_script) -> UNKNOWN (not LOW)
    with _make_client(tmp_path) as client:
        dev_resp = client.post(
            "/api/v1/analyze",
            json={
                "input": "सुरक्षा सलाह: अपना OTP, UPI पिन या पासवर्ड कभी किसी के साथ साझा न करें।",
                "language": "hi",
                "saveToHistory": False,
            },
        )
        assert dev_resp.status_code == 200
        dev_body = dev_resp.json()
        assert dev_body["verdict"] == "SAFE"
        assert dev_body["severity"]["level"] == "UNKNOWN"
        assert "अज्ञात" in dev_body["severity"]["label"]["hi"]

    # 2. ML unavailable with 0 rules -> UNKNOWN (never LOW)
    ml_down = MlClassificationStatus(status="unavailable", label=note, note=note)
    sev_down = compute_risk_severity(
        verdict="SAFE",
        risk_score=0,
        scam_category_key="safe_general",
        rule_hits=[],
        ml_status=ml_down,
        evidence_assessment=EvidenceAssessment(
            status="ml_unavailable",
            requiresFurtherVerification=True,
            ruleSignal="SAFE",
            mlSignal=None,
            mlConfidenceLevel="unavailable",
            headline=note,
            explanation=note,
        ),
    )
    assert sev_down.level == "UNKNOWN"

    # 3. Local fallback unverified_offline placeholder -> UNKNOWN
    sev_offline = compute_risk_severity(
        verdict="SUSPICIOUS",
        risk_score=0,
        scam_category_key="unverified_offline",
        rule_hits=[],
        ml_status=ml_down,
        is_local_fallback=True,
    )
    assert sev_offline.level == "UNKNOWN"

    # 4. Mixed evidence on 0-rule SAFE input -> UNKNOWN
    ml_mixed = MlClassificationStatus(
        status="active",
        label=note,
        note=note,
        urlModel=MlSubModelResult(
            modelName="url",
            modelVersion="1.0.0",
            status="active",
            prediction="DANGEROUS",
            rawScore=0.88,
            note=note,
        ),
    )
    sev_mixed = compute_risk_severity(
        verdict="SAFE",
        risk_score=0,
        scam_category_key="safe_general",
        rule_hits=[],
        ml_status=ml_mixed,
        evidence_assessment=EvidenceAssessment(
            status="mixed_evidence",
            requiresFurtherVerification=True,
            ruleSignal="SAFE",
            mlSignal="DANGEROUS",
            mlConfidenceLevel="high",
            headline=note,
            explanation=note,
        ),
    )
    assert sev_mixed.level == "UNKNOWN"

    # 5. Analysis failure / error state -> UNAVAILABLE
    sev_err = compute_risk_severity(
        verdict="SAFE",
        risk_score=0,
        scam_category_key="safe_general",
        rule_hits=[],
        analysis_error=True,
    )
    assert sev_err.level == "UNAVAILABLE"


def test_eval_suite_preserves_verdicts_and_assigns_non_low_severity_to_all_scams() -> None:
    ds = json.loads(EVAL_DATASET.read_text(encoding="utf-8"))["cases"]
    from app.core.ml_classifier import MlEngine

    ml = MlEngine(REAL_ARTIFACTS)
    for case in ds:
        res = run_analysis_pipeline(
            ScanRequest(input=case["input"], language=case.get("language", "en"), saveToHistory=False),
            ml_engine=ml,
        )
        assert res.severity is not None
        if case["expectedIsRisky"]:
            assert res.severity.level in {"MEDIUM", "HIGH"}, f"{case['id']} must never map to LOW"
        if res.verdict == "DANGEROUS":
            assert res.severity.level == "HIGH"


def test_legacy_sqlite_row_without_severity_deserializes_with_severity(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    store = HistoryStore(db_path)
    legacy_scan = ScanResult(
        id="scan-legacy-1",
        timestamp="2026-11-27T00:00:00Z",
        input="https://rbi.org.in",
        inputType="url",
        scamCategoryKey="safe_general",
        scamCategory=LocalizedText(en="Safe", hi="सुरक्षित"),
        verdict="SAFE",
        riskScore=0,
        summary=LocalizedText(en="Summary", hi="सारांश"),
        mlStatus=MlClassificationStatus(
            status="active",
            label=LocalizedText(en="Active", hi="सक्रिय"),
            note=LocalizedText(en="OK", hi="ठीक"),
        ),
    )
    payload_without_severity = json.loads(legacy_scan.model_dump_json())
    payload_without_severity.pop("severity", None)
    import sqlite3

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO scan_history VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("scan-legacy-1", "2026-11-27T00:00:00Z", "url", "SAFE", 0, "safe_general", json.dumps(payload_without_severity)),
        )
        conn.commit()

    loaded = store.list_scans(limit=10)
    assert len(loaded) == 1
    assert loaded[0].severity is not None
    assert loaded[0].severity.level == "LOW"


def test_feature_phone_endpoint_exposes_centralized_severity(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/feature-phone/analyze-sms",
            json={
                "message": "Urgent bank alert: enter your UPI PIN on collect request to receive Rs 2000 cashback.",
                "language": "hi",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["severity"]["level"] == "HIGH"
        assert body["severity"]["label"]["hi"]


def test_solidity_contract_structure_and_keccak_vectors() -> None:
    sol = CONTRACT_PATH.read_text(encoding="utf-8")
    assert "pragma solidity ^0.8.24;" in sol
    assert "contract ScamKavachEvidenceRegistry" in sol
    assert "function anchorEvidence(bytes32 evidenceHash)" in sol
    assert "function verifyEvidence(bytes32 evidenceHash)" in sol
    assert "event EvidenceAnchored(" in sol
    assert "error InvalidEvidenceHash();" in sol
    assert "error EvidenceAlreadyAnchored(" in sol

    assert (
        keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert keccak256(b"anchorEvidence(bytes32)").hex()[:8] == ANCHOR_EVIDENCE_SELECTOR
    assert keccak256(b"verifyEvidence(bytes32)").hex()[:8] == VERIFY_EVIDENCE_SELECTOR
    assert "0x" + keccak256(b"EvidenceAnchored(bytes32,address,uint64,uint64)").hex() == EVIDENCE_ANCHORED_TOPIC0
    # Standard private key=1 address vector
    assert (
        derive_eth_address("0x" + "0" * 63 + "1")
        == "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    )


def test_canonical_digest_determinism_mutation_and_pii_rejection(tmp_path: Path) -> None:
    r1 = _sample_canonical_report()
    r2 = _sample_canonical_report(
        ruleIds=["otp-credential-ask", "url-brand-impersonation"],
        maskedFindingCategories=["otp_request", "fake_domain"],
    )
    out1 = compute_canonical_digest_response(r1)
    out2 = compute_canonical_digest_response(r2)
    assert out1.canonicalJson == out2.canonicalJson
    assert out1.sha256Digest == out2.sha256Digest
    assert out1.onChainPayloadBytes == 32
    assert out1.contractCalldata == "0x" + ANCHOR_EVIDENCE_SELECTOR + out1.sha256Digest[2:]
    assert len(bytes.fromhex(out1.contractCalldata[2:])) == 36

    # Changed report produces different digest
    r_changed = _sample_canonical_report(riskScore=49)
    out_changed = compute_canonical_digest_response(r_changed)
    assert out_changed.sha256Digest != out1.sha256Digest

    # Cross-language EN + HI determinism test vector
    r_hi = _sample_canonical_report(language="hi")
    out_hi = compute_canonical_digest_response(r_hi)
    assert out_hi.sha256Digest != out1.sha256Digest

    with _make_client(tmp_path) as client:
        # API rejects raw phone number in canonical payload
        bad_pii = client.post(
            "/api/v1/blockchain/canonical-digest",
            json={"report": _sample_canonical_report(scamCategoryKey="+919876543210").model_dump()},
        )
        assert bad_pii.status_code == 422

        # API rejects raw URL in canonical payload
        bad_url = client.post(
            "/api/v1/blockchain/canonical-digest",
            json={"report": _sample_canonical_report(reportId="https://evil.invalid").model_dump()},
        )
        assert bad_url.status_code == 422


def test_blockchain_consent_unconfigured_and_mocked_amoy_verification(tmp_path: Path) -> None:
    with _make_client(tmp_path) as client:
        # Status in unconfigured mode exposes no secrets
        st = client.get("/api/v1/blockchain/status")
        assert st.status_code == 200
        st_body = st.json()
        assert st_body["chainId"] == 80002
        assert st_body["serverSignerConfigured"] is False
        assert st_body["anchorMode"] == "unconfigured"

        digest = compute_canonical_digest_response(_sample_canonical_report()).sha256Digest

        # Missing consent must be blocked with HTTP 400
        no_consent = client.post(
            "/api/v1/blockchain/anchor",
            json={"digest": digest, "userConsent": False, "privacyAcknowledged": False},
        )
        assert no_consent.status_code == 400

        # Consented anchor in unconfigured mode returns clean not_configured (never fakes success)
        unconf_anchor = client.post(
            "/api/v1/blockchain/anchor",
            json={"digest": digest, "userConsent": True, "privacyAcknowledged": True},
        )
        assert unconf_anchor.status_code == 200
        assert unconf_anchor.json()["anchored"] is False
        assert unconf_anchor.json()["status"] == "not_configured"
        assert unconf_anchor.json()["explorerUrl"] is None

        # Unconfigured verify fails honestly as VERIFICATION_UNAVAILABLE
        unconf_verify = client.post(
            "/api/v1/blockchain/verify",
            json={"digest": digest},
        )
        assert unconf_verify.status_code == 200
        assert unconf_verify.json()["status"] == "VERIFICATION_UNAVAILABLE"

    # Mocked Polygon Amoy JSON-RPC for VERIFIED, NOT_ANCHORED, MISMATCH, reverted & unavailable
    test_contract = "0x1111111111111111111111111111111111111111"
    test_pk = "0x" + "0" * 63 + "1"
    test_tx = "0x" + "c" * 64
    base_settings = Settings(
        polygon_amoy_rpc_url="https://rpc-amoy.polygon.technology",
        polygon_amoy_contract_address=test_contract,
        polygon_amoy_signer_private_key=test_pk,
    )
    digest = compute_canonical_digest_response(_sample_canonical_report()).sha256Digest

    def _encode_verify_ret(anchored: bool) -> str:
        word0 = ("0" * 63 + ("1" if anchored else "0"))
        word1 = ("0" * 24 + "7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        word2 = f"{1764288000:064x}"
        word3 = f"{123456:064x}"
        return "0x" + word0 + word1 + word2 + word3

    def _mock_verified_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        m = body["method"]
        if m == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x13882"})
        if m == "eth_getTransactionReceipt":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "status": "0x1",
                        "to": test_contract,
                        "blockNumber": "0x1e240",
                        "logs": [{"address": test_contract, "topics": [EVIDENCE_ANCHORED_TOPIC0, digest]}],
                    },
                },
            )
        if m == "eth_call":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": _encode_verify_ret(True)})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": None})

    res_verified = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=digest,
            tx_hash=test_tx,
            settings=base_settings,
            transport=httpx.MockTransport(_mock_verified_handler),
        )
    )
    assert res_verified.status == "VERIFIED"
    assert res_verified.verified is True
    assert res_verified.blockNumber == 123456
    assert res_verified.explorerUrl == f"https://amoy.polygonscan.com/tx/{test_tx}"

    # Tampered/modified digest mismatch
    tampered_digest = compute_canonical_digest_response(_sample_canonical_report(riskScore=12)).sha256Digest
    res_mismatch = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=tampered_digest,
            expected_digest=digest,
            tx_hash=test_tx,
            settings=base_settings,
            transport=httpx.MockTransport(_mock_verified_handler),
        )
    )
    assert res_mismatch.status == "MISMATCH"
    assert res_mismatch.verified is False

    # Not anchored on-chain
    def _mock_not_anchored(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x13882"})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": _encode_verify_ret(False)})

    res_not_anchored = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=None,
            tx_hash=None,
            settings=base_settings,
            transport=httpx.MockTransport(_mock_not_anchored),
        )
    )
    assert res_not_anchored.status == "NOT_ANCHORED"

    # Server signer confirmed anchor receipt status == 0x1 vs reverted status == 0x0
    def _make_anchor_transport(receipt_status: str) -> httpx.MockTransport:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            m = body["method"]
            if m == "eth_chainId":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x13882"})
            if m == "eth_call":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": _encode_verify_ret(False)})
            if m == "eth_getTransactionCount":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x5"})
            if m == "eth_gasPrice":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x59682f00"})
            if m == "eth_sendRawTransaction":
                raw_hex = body["params"][0]
                assert len(bytes.fromhex(raw_hex[2:])) > 60
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": test_tx})
            if m == "eth_getTransactionReceipt":
                return httpx.Response(
                    200,
                    json={"jsonrpc": "2.0", "id": 1, "result": {"status": receipt_status, "blockNumber": "0x1e240"}},
                )
            return httpx.Response(500)

        return httpx.MockTransport(_handler)

    ok_anchor = asyncio.run(
        anchor_digest_on_chain(
            digest_hex=digest,
            user_consent=True,
            privacy_acknowledged=True,
            settings=base_settings,
            transport=_make_anchor_transport("0x1"),
            receipt_poll_attempts=1,
            receipt_poll_delay_s=0.0,
        )
    )
    assert ok_anchor.anchored is True
    assert ok_anchor.status == "anchored"
    assert ok_anchor.txHash == test_tx
    assert ok_anchor.explorerUrl == f"https://amoy.polygonscan.com/tx/{test_tx}"

    reverted_anchor = asyncio.run(
        anchor_digest_on_chain(
            digest_hex=digest,
            user_consent=True,
            privacy_acknowledged=True,
            settings=base_settings,
            transport=_make_anchor_transport("0x0"),
            receipt_poll_attempts=1,
            receipt_poll_delay_s=0.0,
        )
    )
    assert reverted_anchor.anchored is False
    assert reverted_anchor.status == "failed"


def test_security_audit_eip155_vector_receipt_origin_chain_and_gas_guards(tmp_path: Path) -> None:
    from app.core.blockchain_evidence import (
        _G,
        _N,
        _rfc6979_k,
        _rlp_encode,
        _scalar_mult,
        _valid_contract_address,
        build_explorer_tx_url,
    )

    # 1. Exact published Ethereum EIP-155 specification vector
    pk = "0x4646464646464646464646464646464646464646464646464646464646464646"
    priv = int(pk[2:], 16)
    to = bytes.fromhex("3535353535353535353535353535353535353535")
    unsigned_vec = [9, 20000000000, 21000, to, 1000000000000000000, b"", 1, 0, 0]
    rlp_unsigned = _rlp_encode(unsigned_vec)
    assert (
        rlp_unsigned.hex()
        == "ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080"
    )
    txh = keccak256(rlp_unsigned)
    assert txh.hex() == "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
    k = _rfc6979_k(priv, txh)
    rx, ry = _scalar_mult(k, _G)
    r = rx % _N
    s = (pow(k, -1, _N) * (int.from_bytes(txh, "big") + r * priv)) % _N
    yp = ry & 1
    if s > _N // 2:
        s = _N - s
        yp ^= 1
    v = yp + 35 + 2
    signed = _rlp_encode([9, 20000000000, 21000, to, 1000000000000000000, b"", v, r, s])
    assert (
        signed.hex()
        == "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
    )

    # 2. Zero/burn contract addresses & mainnet explorer URLs are rejected/locked
    assert _valid_contract_address("0x0000000000000000000000000000000000000000") is None
    assert _valid_contract_address("0x0000000000000000000000000000000000000002") is None
    valid_tx = "0x" + "f" * 64
    assert build_explorer_tx_url(valid_tx, "https://polygonscan.com") == f"https://amoy.polygonscan.com/tx/{valid_tx}"

    test_contract = "0x1111111111111111111111111111111111111111"
    test_pk = "0x" + "0" * 63 + "1"
    settings = Settings(
        polygon_amoy_rpc_url="https://rpc-amoy.polygon.technology",
        polygon_amoy_contract_address=test_contract,
        polygon_amoy_signer_private_key=test_pk,
    )
    digest = compute_canonical_digest_response(_sample_canonical_report()).sha256Digest

    # 3. Missing receipt (`None`) when `tx_hash` provided must report NOT_ANCHORED (never pass silently)
    missing_rcpt = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=digest,
            tx_hash=valid_tx,
            settings=settings,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": "0x13882"
                        if json.loads(req.content)["method"] == "eth_chainId"
                        else None,
                    },
                )
            ),
        )
    )
    assert missing_rcpt.status == "NOT_ANCHORED"

    # 4. Receipt targeting wrong contract, missing/None destination, pending blockNumber, or missing EvidenceAnchored log fail closed
    wrong_contract_rcpt = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=digest,
            tx_hash=valid_tx,
            settings=settings,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": "0x13882"
                        if json.loads(req.content)["method"] == "eth_chainId"
                        else {
                            "status": "0x1",
                            "blockNumber": "0x1",
                            "to": "0x2222222222222222222222222222222222222222",
                            "logs": [],
                        },
                    },
                )
            ),
        )
    )
    assert wrong_contract_rcpt.status == "MISMATCH"
    assert wrong_contract_rcpt.verified is False

    # Missing / None receipt.to (e.g. contract creation or malformed receipt) MUST fail closed even if eth_call says anchored
    def _make_receipt_vs_anchored_transport(receipt_obj: dict) -> httpx.MockTransport:
        def _h(req: httpx.Request) -> httpx.Response:
            m = json.loads(req.content)["method"]
            if m == "eth_chainId":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x13882"})
            if m == "eth_getTransactionReceipt":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": receipt_obj})
            if m == "eth_call":
                # Simulate digest already anchored via a DIFFERENT transaction
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": (
                            "0x"
                            + ("0" * 63 + "1")
                            + ("0" * 24 + "7e5f4552091a69125d5dfcb7b8c2659029395bdf")
                            + ("0" * 63 + "1")
                            + ("0" * 63 + "a")
                        ),
                    },
                )
            return httpx.Response(500)

        return httpx.MockTransport(_h)

    missing_to_rcpt = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=digest,
            tx_hash=valid_tx,
            settings=settings,
            transport=_make_receipt_vs_anchored_transport(
                {
                    "status": "0x1",
                    "blockNumber": "0x2",
                    "to": None,
                    "logs": [{"address": test_contract, "topics": [EVIDENCE_ANCHORED_TOPIC0, digest]}],
                }
            ),
        )
    )
    assert missing_to_rcpt.status == "MISMATCH"
    assert missing_to_rcpt.verified is False

    # Unrelated call to registry contract with NO EvidenceAnchored event for digest MUST fail closed (never VERIFIED)
    unrelated_logs_rcpt = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=digest,
            tx_hash=valid_tx,
            settings=settings,
            transport=_make_receipt_vs_anchored_transport(
                {
                    "status": "0x1",
                    "blockNumber": "0x2",
                    "to": test_contract,
                    "logs": [],
                }
            ),
        )
    )
    assert unrelated_logs_rcpt.status == "MISMATCH"
    assert unrelated_logs_rcpt.verified is False

    # Pending receipt lacking blockNumber fails safely as NOT_ANCHORED
    pending_rcpt = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=digest,
            tx_hash=valid_tx,
            settings=settings,
            transport=_make_receipt_vs_anchored_transport({"status": "0x1", "to": test_contract, "logs": []}),
        )
    )
    assert pending_rcpt.status == "NOT_ANCHORED"
    assert pending_rcpt.verified is False

    # 5. Non-string/null eth_chainId fails safely as VERIFICATION_UNAVAILABLE
    bad_chain = asyncio.run(
        verify_digest_on_chain(
            recomputed_digest=digest,
            expected_digest=None,
            tx_hash=None,
            settings=settings,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": None})
            ),
        )
    )
    assert bad_chain.status == "VERIFICATION_UNAVAILABLE"

    # 6. Rogue gas price exceeds 500 Gwei cap and aborts safely before tx broadcast
    sent_raw = False

    def _rogue_gas_handler(req: httpx.Request) -> httpx.Response:
        nonlocal sent_raw
        m = json.loads(req.content)["method"]
        if m == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x13882"})
        if m == "eth_call":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x" + "0" * 256})
        if m == "eth_getTransactionCount":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x1"})
        if m == "eth_gasPrice":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0xffffffffffffffff"})
        if m == "eth_sendRawTransaction":
            sent_raw = True
        return httpx.Response(500)

    rogue_res = asyncio.run(
        anchor_digest_on_chain(
            digest_hex=digest,
            user_consent=True,
            privacy_acknowledged=True,
            settings=settings,
            transport=httpx.MockTransport(_rogue_gas_handler),
        )
    )
    assert rogue_res.anchored is False
    assert rogue_res.status == "unavailable"
    assert sent_raw is False

    # 7. Unbounded element strings & malformed txHash rejected at schema validation
    with _make_client(tmp_path) as client:
        oversized_payload = _sample_canonical_report().model_dump()
        oversized_payload["ruleIds"] = ["x" * 120]
        bad_slug = client.post(
            "/api/v1/blockchain/canonical-digest",
            json={"report": oversized_payload},
        )
        assert bad_slug.status_code == 422
        bad_tx = client.post(
            "/api/v1/blockchain/verify",
            json={"digest": digest, "txHash": "0x" + "g" * 64},
        )
        assert bad_tx.status_code == 422


def _sample_v2_snapshot(**changes) -> CanonicalEvidenceSnapshotV2:
    base = dict(
        schemaVersion="scam-kavach.evidence-report.v2",
        reportId="scan-v2-vector-001",
        scanTimestamp="2026-11-28T04:15:00Z",
        language="hi",
        inputType="mixed",
        verdict="DANGEROUS",
        severity="HIGH",
        riskScore=84,
        scamCategoryKey="fake_kyc",
        privacyMode="masked",
        submittedText="प्रिय ग्राहक, OTP [MASKED-OTP] साझा करें http://sbi-kyc-portal.xyz ******3210 ok***@ybl 🚨",
        urls=["http://sbi-kyc-portal.xyz", "https://bit.ly/3xYzDemo"],
        phoneNumbers=["******3210"],
        upiIds=["ok***@ybl"],
        ruleIds=["otp-credential-ask", "url-brand-impersonation"],
        ruleHitsSummary=["otp-credential-ask:high:28", "url-brand-impersonation:high:35"],
        annotationCategories=["fake_domain", "otp_request"],
        findingPhrases=["http://sbi-kyc-portal.xyz", "OTP [MASKED-OTP]"],
        entityCounts=CanonicalEntityCounts(urlCount=2, maskedPhoneCount=1, maskedUpiCount=1),
        ocrUsed=True,
        ocrText="OCR: Pay via QR ok***@ybl",
        containsPaymentQr=True,
        qrPayloads=["upi://pay?pa=ok***@ybl"],
        complaintDraft="सेवा में, साइबर क्राइम सेल — खाता KYC धोखाधड़ी रिपोर्ट (1930)।",
    )
    base.update(changes)
    return CanonicalEvidenceSnapshotV2(**base)


def test_privacy_v2_keyed_commitments_unlinked_tamper_and_v1_compat(
    tmp_path: Path,
    caplog,
) -> None:
    import hashlib
    import unicodedata

    # 1. CSRNG secrets must be non-zero and unlinkable across repeated generations
    sec1 = generate_v2_secrets()
    sec2 = generate_v2_secrets()
    assert sec1.bundleNonce != "0x" + ("0" * 64)
    assert sec1.commitmentKey != "0x" + ("0" * 64)
    assert sec1.bundleNonce != sec1.commitmentKey
    assert sec1.bundleNonce != sec2.bundleNonce
    assert sec1.commitmentKey != sec2.commitmentKey

    snap = _sample_v2_snapshot()
    env1, json1, dig1 = compute_v2_commitments(snap, sec1.bundleNonce, sec1.commitmentKey)
    env2, json2, dig2 = compute_v2_commitments(snap, sec2.bundleNonce, sec2.commitmentKey)

    # Identical evidence produces completely distinct commitments under fresh CSRNG secrets
    assert dig1 != dig2
    assert env1.urlsCommitment != env2.urlsCommitment
    assert env1.draftCommitment != env2.draftCommitment
    assert json1 != json2

    # 2. Reproducibility with saved key + nonce, plus canonical sorting and Devanagari NFC parity
    nfd_draft = unicodedata.normalize("NFD", snap.complaintDraft)
    snap_reordered = _sample_v2_snapshot(
        urls=list(reversed(snap.urls)),
        ruleIds=list(reversed(snap.ruleIds)),
        complaintDraft=nfd_draft,
    )
    env1_repro, json1_repro, dig1_repro = compute_v2_commitments(
        snap_reordered, sec1.bundleNonce, sec1.commitmentKey
    )
    assert dig1_repro == dig1
    assert json1_repro == json1
    assert env1_repro == env1

    # 3. Redacted envelope hides unsalted URL digests, draft hashes, timestamps, rules, and raw PII
    raw_url_sha = "0x" + hashlib.sha256(b"http://sbi-kyc-portal.xyz").hexdigest()
    for leaked in (
        "urlDigests",
        "complaintDraftSha256",
        "sbi-kyc-portal",
        "fake_kyc",
        "2026-11-28",
        "otp-credential-ask",
        "3210",
        "ok***@ybl",
        sec1.commitmentKey[2:],
    ):
        assert leaked not in json1
    assert raw_url_sha not in json1

    # 4. Tampering ANY evidence field triggers MISMATCH and pinpoints the changed sub-commitment
    mutations = [
        ("metaCommitment", {"riskScore": 12}),
        ("metaCommitment", {"verdict": "SAFE"}),
        ("metaCommitment", {"scanTimestamp": "2026-11-28T04:15:01Z"}),
        ("urlsCommitment", {"urls": ["http://sbi-kyc-portal.xyz"]}),
        ("findingsCommitment", {"ruleHitsSummary": ["otp-credential-ask:high:99"]}),
        ("entitiesCommitment", {"phoneNumbers": ["******9999"]}),
        ("entitiesCommitment", {"ocrText": "OCR modified"}),
        ("draftCommitment", {"complaintDraft": snap.complaintDraft + " (edited)"}),
    ]
    for expected_section, patch in mutations:
        tampered = _sample_v2_snapshot(**patch)
        check = verify_v2_bundle_integrity(
            tampered,
            sec1.bundleNonce,
            sec1.commitmentKey,
            expected_anchor_digest=dig1,
            expected_envelope=env1,
        )
        assert check["matched"] is False
        assert expected_section in check["mismatchedSections"]
        assert "anchorDigest" in check["mismatchedSections"]

    # Wrong commitment key also causes MISMATCH
    wrong_key_check = verify_v2_bundle_integrity(
        snap,
        sec1.bundleNonce,
        sec2.commitmentKey,
        expected_anchor_digest=dig1,
        expected_envelope=env1,
    )
    assert wrong_key_check["matched"] is False

    # Request repr() must never leak commitmentKey
    req_model = CanonicalV2CommitmentRequest(
        snapshot=snap, bundleNonce=sec1.bundleNonce, commitmentKey=sec1.commitmentKey
    )
    assert sec1.commitmentKey[2:] not in repr(req_model)

    # 5. API routes: canonical-digest-v2 (with no-store header), v1 backward compat, and digest-only verify
    with _make_client(tmp_path) as client, caplog.at_level("INFO"):
        v2_resp = client.post(
            "/api/v1/blockchain/canonical-digest-v2",
            json={
                "snapshot": snap.model_dump(),
                "bundleNonce": sec1.bundleNonce,
                "commitmentKey": sec1.commitmentKey,
            },
        )
        assert v2_resp.status_code == 200
        assert "no-store" in (v2_resp.headers.get("cache-control") or "")
        v2_body = v2_resp.json()
        assert v2_body["schemaVersion"] == "scam-kavach.evidence-report.v2"
        assert v2_body["anchorDigest"] == dig1
        assert v2_body["ephemeralSecrets"] is None
        assert v2_body["contractCalldata"] == f"0x{ANCHOR_EVIDENCE_SELECTOR}{dig1[2:]}"

        # Reject zero commitmentKey / partial secret pair
        zero_resp = client.post(
            "/api/v1/blockchain/canonical-digest-v2",
            json={
                "snapshot": snap.model_dump(),
                "bundleNonce": "0x" + ("0" * 64),
                "commitmentKey": sec1.commitmentKey,
            },
        )
        assert zero_resp.status_code == 422

        partial_resp = client.post(
            "/api/v1/blockchain/canonical-digest-v2",
            json={"snapshot": snap.model_dump(), "bundleNonce": sec1.bundleNonce},
        )
        assert partial_resp.status_code == 422

        # Digest-only verification never sends commitmentKey
        verify_v2 = client.post(
            "/api/v1/blockchain/verify",
            json={"digest": dig1, "expectedDigest": dig1},
        )
        assert verify_v2.status_code == 200
        assert verify_v2.json()["recomputedDigest"] == dig1

        # v1 endpoint & computation remain intact
        v1_rep = _sample_canonical_report()
        v1_resp = client.post(
            "/api/v1/blockchain/canonical-digest",
            json={"report": v1_rep.model_dump()},
        )
        assert v1_resp.status_code == 200
        assert v1_resp.json()["schemaVersion"] == "scam-kavach.evidence-report.v1"

    # Zero secret leakage into logs
    assert sec1.commitmentKey[2:] not in caplog.text


def test_remediation_rate_limits_proxy_spoofing_prod_history_v2_secret_and_proxy_hardening(
    tmp_path: Path,
) -> None:
    import time
    from app.core.domain_intel import RdapRateLimiter
    from app.core.security import resolve_rate_limit_client_key

    # 1. Bounded rate limiter prunes expired buckets and caps tracked keys
    limiter = RdapRateLimiter(max_requests=2, window_seconds=0.08, max_keys=3)
    for idx in range(10):
        assert limiter.allow(f"ip-{idx}") is True
    assert len(limiter._hits) <= 3
    time.sleep(0.1)
    assert limiter.tracked_key_count == 0

    # Safe client key normalizer ignores weird strings safely
    assert resolve_rate_limit_client_key("::ffff:127.0.0.1") == "::ffff:127.0.0.1"
    assert resolve_rate_limit_client_key(None) == "unknown"

    # 2. Enforce /analyze, GET /history, DELETE /history rate limits & spoofed X-Forwarded-For resistance
    with _make_client(tmp_path) as dev_client:
        app_ref = dev_client.app
        app_ref.state.analyze_rate_limiter = RdapRateLimiter(max_requests=3, window_seconds=60, max_keys=10)
        app_ref.state.history_read_rate_limiter = RdapRateLimiter(max_requests=3, window_seconds=60, max_keys=10)
        app_ref.state.history_delete_rate_limiter = RdapRateLimiter(max_requests=2, window_seconds=60, max_keys=10)

        for i in range(3):
            ok = dev_client.post(
                "/api/v1/analyze",
                headers={"X-Forwarded-For": f"203.0.113.{i + 1}"},
                json={"input": f"Benign reference note #{i}", "language": "en", "saveToHistory": False},
            )
            assert ok.status_code == 200
        # 4th attempt with a DIFFERENT spoofed X-Forwarded-For must STILL trigger 429 on real peer
        blocked_analyze = dev_client.post(
            "/api/v1/analyze",
            headers={"X-Forwarded-For": "198.51.100.99"},
            json={"input": "Benign reference note #4", "language": "en", "saveToHistory": False},
        )
        assert blocked_analyze.status_code == 429

        for i in range(3):
            assert (
                dev_client.get(
                    "/api/v1/history",
                    headers={"X-Forwarded-For": f"198.51.100.{i + 10}"},
                ).status_code
                == 200
            )
        assert (
            dev_client.get(
                "/api/v1/history",
                headers={"X-Forwarded-For": "198.51.100.250"},
            ).status_code
            == 429
        )

        # Dev allows DELETE /history cleanly up to limit
        assert dev_client.delete("/api/v1/history").status_code == 200
        assert dev_client.delete("/api/v1/history").status_code == 200
        assert dev_client.delete("/api/v1/history").status_code == 429

    # 3. History credential masking: /analyze returns unaltered input; /history persists masked copy
    mask_db = tmp_path / "hist_mask.db"
    sensitive_msg = (
        "URGENT SBI KYC expired! OTP 458912, password: Secret@2026, Aadhaar 1234 5678 9012, "
        "pay fraudster@okicici or call +91 9876543210 http://sbi-kyc-check.xyz"
    )
    with TestClient(create_app(Settings(sqlite_db_path=str(mask_db), ml_artifacts_dir=str(REAL_ARTIFACTS)))) as c:
        live_res = c.post("/api/v1/analyze", json={"input": sensitive_msg, "language": "en", "saveToHistory": True})
        assert live_res.status_code == 200
        live_body = live_res.json()
        assert "458912" in live_body["input"]
        assert "Secret@2026" in live_body["input"]

        stored_hist = c.get("/api/v1/history").json()["items"]
        assert len(stored_hist) == 1
        saved_input = stored_hist[0]["input"]
        for leaked in ("458912", "Secret@2026", "fraudster@okicici", "9876543210", "1234 5678 9012"):
            assert leaked not in saved_input
        assert "http://sbi-kyc-check.xyz" in saved_input
        for ann in stored_hist[0]["annotations"]:
            assert saved_input[ann["startIndex"] : ann["endIndex"]] == ann["phrase"]

    # 4. Production shared history privacy & v2 secret boundary enforcement
    from app.db.history_store import HistoryStore

    prod_db = tmp_path / "prod_policy.db"
    admin_secret = "ScamKavachProdAdminToken_2026_Strict!"
    prod_settings = Settings(
        app_env="production",
        sqlite_db_path=str(prod_db),
        ml_artifacts_dir=str(REAL_ARTIFACTS),
        admin_history_token=admin_secret,
    )
    with TestClient(create_app(prod_settings)) as prod_client:
        # Visitor A analyzes with saveToHistory=True: live analysis succeeds, ZERO rows stored on shared server SQLite
        visitor_a_scan = prod_client.post(
            "/api/v1/analyze",
            json={
                "input": "URGENT SBI KYC blocked! OTP 458912 https://sbi-kyc-verify-now.xyz",
                "language": "en",
                "saveToHistory": True,
            },
        )
        assert visitor_a_scan.status_code == 200
        assert "458912" in visitor_a_scan.json()["input"]
        assert HistoryStore(prod_db).count_scans() == 0

        # /health in production reports serverHistoryEnabled=False and storedHistoryCount=0
        prod_health = prod_client.get("/api/v1/health").json()
        assert prod_health["serverHistoryEnabled"] is False
        assert prod_health["storedHistoryCount"] == 0

        # Anonymous Visitor B MUST NOT be able to read shared history (403) even if rows exist on disk
        seed_store = HistoryStore(prod_db)
        from app.schemas.scan import ScanResult
        seed_store.save_scan(ScanResult(**visitor_a_scan.json()))
        assert seed_store.count_scans() == 1
        assert prod_client.get("/api/v1/health").json()["storedHistoryCount"] == 0
        assert prod_client.get("/api/v1/history").status_code == 403
        assert prod_client.get("/api/v1/history", headers={"X-Admin-Token": admin_secret}).status_code == 403

        # Anonymous & wrong-token DELETE MUST return 403 and preserve SQLite records
        assert prod_client.delete("/api/v1/history").status_code == 403
        assert prod_client.delete("/api/v1/history", headers={"X-Admin-Token": "wrong"}).status_code == 403
        assert seed_store.count_scans() == 1

        # Matching X-Admin-Token maintenance delete succeeds cleanly
        ok_del = prod_client.delete("/api/v1/history", headers={"X-Admin-Token": admin_secret})
        assert ok_del.status_code == 200
        assert ok_del.json()["deleted"] == 1

        # Production /canonical-digest-v2 MUST refuse requests missing client bundleNonce/commitmentKey
        snap = _sample_v2_snapshot()
        no_key_prod = prod_client.post(
            "/api/v1/blockchain/canonical-digest-v2",
            json={"snapshot": snap.model_dump()},
        )
        assert no_key_prod.status_code == 400
        assert "ephemeralSecrets" not in no_key_prod.text

        # With client-generated secrets, returns commitment cleanly with ephemeralSecrets=None
        sec = generate_v2_secrets()
        ok_prod_v2 = prod_client.post(
            "/api/v1/blockchain/canonical-digest-v2",
            json={
                "snapshot": snap.model_dump(),
                "bundleNonce": sec.bundleNonce,
                "commitmentKey": sec.commitmentKey,
            },
        )
        assert ok_prod_v2.status_code == 200
        assert ok_prod_v2.json()["ephemeralSecrets"] is None

    # 5. Deployment config checks: Firebase CSP/headers, Dockerfile proxy restriction, trust_env=False
    firebase_cfg = json.loads((REPO_ROOT / "firebase.json").read_text(encoding="utf-8"))
    headers_map = {h["source"]: {e["key"]: e["value"] for e in h["headers"]} for h in firebase_cfg["hosting"]["headers"]}
    assert headers_map["/index.html"]["Cache-Control"] == "no-cache"
    assert headers_map["**"]["X-Content-Type-Options"] == "nosniff"
    assert headers_map["**"]["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in headers_map["**"]["Content-Security-Policy"]
    assert "https://fonts.googleapis.com" in headers_map["**"]["Content-Security-Policy"]

    dockerfile_txt = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "--forwarded-allow-ips='*'" not in dockerfile_txt
    assert "--forwarded-allow-ips='127.0.0.1," in dockerfile_txt

    assert "trust_env=False" in (REPO_ROOT / "backend" / "app" / "core" / "domain_intel.py").read_text(encoding="utf-8")
    assert (REPO_ROOT / "backend" / "app" / "core" / "blockchain_evidence.py").read_text(encoding="utf-8").count("trust_env=False") >= 2



