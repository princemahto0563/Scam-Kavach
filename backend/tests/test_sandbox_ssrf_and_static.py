from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import socket
import ssl
from typing import Any
from unittest.mock import patch
from fastapi.testclient import TestClient
import httpx
import pytest

from app.api import routes as api_routes
from app.config import Settings
from app.core.sandbox_inspector import (
    MAX_SANDBOX_BODY_BYTES,
    SandboxInspectionError,
    _PinnedAsyncNetworkBackend,
    run_sandbox_inspection,
    validate_and_resolve_sandbox_target,
)
from app.main import create_app


def _fake_public_resolver(ip_list: list[str]):
    def _resolve(host: str, port: int, family: int = 0, type: int = socket.SOCK_STREAM):
        del host, family
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, type, 6, "", (ip, port)) for ip in ip_list]

    return _resolve


class _RecordingMockStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], on_chunk=None) -> None:
        self._chunks = chunks
        self._on_chunk = on_chunk

    async def __aiter__(self):
        for chunk in self._chunks:
            if self._on_chunk:
                self._on_chunk(chunk)
            yield chunk


def _make_mock_transport(
    seen_calls: list[tuple[str, str, int, str]],
    handler,
):
    """Build a per-hop transport factory that records (url, ascii_host, port, pinned_ip) cleanly."""

    def factory(expected_host: str, port: int, pinned_ip: str, ssl_ctx: ssl.SSLContext) -> httpx.AsyncBaseTransport:
        assert isinstance(ssl_ctx, ssl.SSLContext)
        assert ssl_ctx.check_hostname is True

        class _Transport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                seen_calls.append((str(request.url), expected_host, port, pinned_ip))
                return await handler(request, expected_host, port, pinned_ip)

        return _Transport()

    return factory


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost/admin",
        "https://LOCALHOST./secret",
        "http://sub.localhost/",
        "http://127.0.0.1/",
        "http://127.0.0.99/status",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://127.1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://10.0.0.5/internal",
        "http://172.16.0.10/db",
        "https://192.168.1.1/router",
        "http://[fc00::1]/",
        "http://[fd12:3456:789a::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[fe80::1]/",
        "http://[fe80::1%25en0]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[64:ff9b::7f00:1]/admin",
        "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.100.100.200/latest/meta-data/",
        "https://printer.local/config",
        "https://vault.internal/token",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://example.com:8443/admin",
        "http://example.com:8080/console",
        "http://example.com:22/",
        "https://user:pass@example.com/login",
    ],
)
def test_ssrf_guard_blocks_private_loopback_metadata_schemes_and_ports(blocked_url: str) -> None:
    res = asyncio.run(run_sandbox_inspection(blocked_url, resolver=_fake_public_resolver(["93.184.216.34"])))
    assert res.status in {"blocked_ssrf", "invalid_url"}
    assert res.advisoryVerdict is None
    assert res.blockedOrFailedReason is not None
    # Never expose internal IP strings or infrastructure details in user-facing text
    reason_en = res.blockedOrFailedReason.en.lower()
    assert "127.0.0.1" not in reason_en
    assert "169.254.169.254" not in reason_en
    assert "10.0.0.5" not in reason_en


def test_dns_resolving_to_private_or_mixed_public_private_ips_fails_closed() -> None:
    assert validate_and_resolve_sandbox_target("https://93.184.216.34/safe") == (
        "https://93.184.216.34/safe",
        "93.184.216.34",
        443,
        "93.184.216.34",
    )
    called = False

    def forbidden_factory(*_args: Any):
        nonlocal called
        called = True
        raise AssertionError("Transport must NEVER be called when DNS returns private IPs")

    # 1. Pure private DNS response
    res_priv = asyncio.run(
        run_sandbox_inspection(
            "https://rebind-private.example/",
            resolver=_fake_public_resolver(["10.20.30.40"]),
            transport_factory=forbidden_factory,
        )
    )
    assert res_priv.status == "blocked_ssrf"
    assert res_priv.advisoryVerdict is None
    assert "10.20.30.40" not in res_priv.blockedOrFailedReason.en
    assert called is False

    # 2. Mixed public + private DNS response (must reject entire resolution fail-closed)
    res_mixed = asyncio.run(
        run_sandbox_inspection(
            "https://mixed-dns.example/",
            resolver=_fake_public_resolver(["93.184.216.34", "192.168.0.1"]),
            transport_factory=forbidden_factory,
        )
    )
    assert res_mixed.status == "blocked_ssrf"
    assert res_mixed.advisoryVerdict is None
    assert called is False


def test_true_dns_pinning_prevents_second_lookup_and_pins_socket_destination() -> None:
    resolve_count = 0

    def flipping_resolver(host: str, port: int, family: int = 0, type: int = socket.SOCK_STREAM):
        nonlocal resolve_count
        resolve_count += 1
        del host, family
        if resolve_count == 1:
            return [(socket.AF_INET, type, 6, "", ("93.184.216.34", port))]
        # Second lookup would flip to loopback if code failed to pin!
        return [(socket.AF_INET, type, 6, "", ("127.0.0.1", port))]

    seen_calls: list[tuple[str, str, int, str]] = []

    async def ok_handler(request: httpx.Request, expected_host: str, port: int, pinned_ip: str):
        assert request.headers["host"] == expected_host
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html><title>Public</title><body>Hello</body></html>")

    res = asyncio.run(
        run_sandbox_inspection(
            "https://rebind-victim.example/page",
            resolver=flipping_resolver,
            transport_factory=_make_mock_transport(seen_calls, ok_handler),
        )
    )
    assert res.status == "inspected"
    # DNS resolved ONCE for that single hop and pinned 93.184.216.34; flipping lookup #2 was never triggered
    assert resolve_count == 1
    assert seen_calls == [("https://rebind-victim.example/page", "rebind-victim.example", 443, "93.184.216.34")]

    # Directly verify _PinnedAsyncNetworkBackend socket connect rewrites host -> pinned_ip & disables unix sockets
    recorded_connects: list[tuple[str, int]] = []

    class _FakeInnerBackend:
        async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            del timeout, local_address, socket_options
            recorded_connects.append((host, port))
            return object()

        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise AssertionError("Should be unreachable")

        async def sleep(self, seconds):
            del seconds

    pinned_backend = _PinnedAsyncNetworkBackend(
        inner=_FakeInnerBackend(),  # type: ignore[arg-type]
        expected_host="rebind-victim.example",
        pinned_ip="93.184.216.34",
    )
    asyncio.run(pinned_backend.connect_tcp("rebind-victim.example", 443))
    assert recorded_connects == [("93.184.216.34", 443)]

    with pytest.raises(SandboxInspectionError):
        asyncio.run(pinned_backend.connect_tcp("other-host.example", 443))
    with pytest.raises(SandboxInspectionError):
        asyncio.run(pinned_backend.connect_tcp("rebind-victim.example", 8080))
    with pytest.raises(SandboxInspectionError):
        asyncio.run(pinned_backend.connect_unix_socket("/var/run/docker.sock"))


def test_public_http_and_https_static_html_strips_scripts_extracts_forms_and_never_fetches_subresources() -> None:
    seen_calls: list[tuple[str, str, int, str]] = []

    html_doc = """
    <!doctype html>
    <html>
      <head>
        <title>SBI KYC Immediate Update Portal</title>
        <meta name="description" content="Urgent YONO PAN verification required now" />
        <meta http-equiv="refresh" content="0;url=https://second-stage.xyz/next" />
        <link rel="stylesheet" href="https://cdn-attacker.example/style.css" />
        <script>window.location='https://script-exec.example'; alert('XSS');</script>
      </head>
      <body>
        <img src="https://tracker.example/pixel.png" />
        <iframe src="https://hidden-frame.example/embed"></iframe>
        <h1>Dear SBI Customer, your YONO account will be blocked in 2 hours due to expired PAN KYC!</h1>
        <p>Enter OTP and pay Rs. 99 processing fee to unlock.</p>
        <form method="POST" action="https://harvest-otp.xyz/collect">
          <input type="text" name="customer_otp" placeholder="Enter OTP" />
          <input type="password" name="yono_pin" placeholder="Enter PIN" />
        </form>
      </body>
    </html>
    """

    async def ok_handler(request: httpx.Request, expected_host: str, port: int, pinned_ip: str):
        del expected_host, port, pinned_ip
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text=html_doc,
        )

    for url, expected_port in (("http://sbi-kyc-fake.example/login", 80), ("https://sbi-kyc-fake.example/login", 443)):
        seen_calls.clear()
        res = asyncio.run(
            run_sandbox_inspection(
                url,
                resolver=_fake_public_resolver(["93.184.216.34"]),
                transport_factory=_make_mock_transport(seen_calls, ok_handler),
            )
        )
        assert res.status == "inspected"
        assert len(seen_calls) == 1
        assert seen_calls[0][2] == expected_port
        # Verify zero subresource fetches happened (no CSS, PNG, iframe, script, or meta-refresh URL)
        assert not any("tracker.example" in c[0] or "cdn-attacker" in c[0] or "second-stage" in c[0] for c in seen_calls)
        assert res.pageTitle == "SBI KYC Immediate Update Portal"
        assert res.metaDescription == "Urgent YONO PAN verification required now"
        assert res.scriptTagCount == 1
        assert res.iframeCount == 1
        assert res.metaRefreshPresent is True
        assert "window.location" not in (res.visibleText or "")
        assert "alert('XSS')" not in (res.visibleText or "")
        assert res.formCount == 1
        assert res.forms[0].method == "POST"
        assert res.forms[0].action == "https://harvest-otp.xyz/collect"
        assert res.forms[0].hasPasswordField is True
        assert res.forms[0].hasSensitiveField is True
        assert res.advisoryVerdict == "DANGEROUS"
        assert "Static inspection only" in res.executionPolicyNote.en


def test_redirects_revalidate_each_hop_block_private_targets_and_cap_at_3_hops() -> None:
    seen_calls: list[tuple[str, str, int, str]] = []

    def multi_resolver(host: str, port: int, family: int = 0, type: int = socket.SOCK_STREAM):
        del family
        if "private-target" in host:
            return [(socket.AF_INET, type, 6, "", ("169.254.169.254", port))]
        return [(socket.AF_INET, type, 6, "", ("93.184.216.34", port))]

    # 1. Redirect from public -> private metadata target
    async def redirect_to_internal(request: httpx.Request, *_args: Any):
        return httpx.Response(302, headers={"location": "http://private-target.example/latest/meta-data/"})

    res_ssrf_redir = asyncio.run(
        run_sandbox_inspection(
            "https://public-hop.example/",
            resolver=multi_resolver,
            transport_factory=_make_mock_transport(seen_calls, redirect_to_internal),
        )
    )
    assert res_ssrf_redir.status == "blocked_ssrf"
    assert res_ssrf_redir.advisoryVerdict is None
    # Transport NEVER called private-target.example!
    assert all("private-target" not in c[0] for c in seen_calls)

    # 2. Exceeding 3 redirects fails closed cleanly
    seen_calls.clear()
    hop_counter = {"n": 0}

    async def endless_redirect(request: httpx.Request, *_args: Any):
        hop_counter["n"] += 1
        return httpx.Response(302, headers={"location": f"https://hop{hop_counter['n']}.example/step"})

    res_limit = asyncio.run(
        run_sandbox_inspection(
            "https://hop0.example/",
            resolver=multi_resolver,
            transport_factory=_make_mock_transport(seen_calls, endless_redirect),
        )
    )
    assert res_limit.status == "redirect_limit"
    assert res_limit.advisoryVerdict is None
    assert len(seen_calls) == 4  # initial + 3 hops max; 4th redirect aborted


def test_timeouts_oversized_streaming_and_non_html_fail_safely() -> None:
    seen_calls: list[tuple[str, str, int, str]] = []

    # 1. Timeout handling
    async def timeout_handler(*_args: Any):
        raise httpx.ReadTimeout("read timeout")

    res_to = asyncio.run(
        run_sandbox_inspection(
            "https://slow-site.example/",
            resolver=_fake_public_resolver(["93.184.216.34"]),
            transport_factory=_make_mock_transport(seen_calls, timeout_handler),
        )
    )
    assert res_to.status == "timeout"
    assert res_to.advisoryVerdict is None

    # 2. Streaming body limit (> 256 KB) aborts mid-stream without downloading remaining chunks
    streamed_chunks = 0

    def on_chunk(_chunk: bytes):
        nonlocal streamed_chunks
        streamed_chunks += 1

    async def huge_stream_handler(*_args: Any):
        big_chunks = [b"A" * 65536 for _ in range(10)]  # 640 KB total across 10 chunks
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            stream=_RecordingMockStream(big_chunks, on_chunk=on_chunk),
        )

    res_big = asyncio.run(
        run_sandbox_inspection(
            "https://huge-page.example/",
            resolver=_fake_public_resolver(["93.184.216.34"]),
            transport_factory=_make_mock_transport(seen_calls, huge_stream_handler),
        )
    )
    assert res_big.status == "oversized"
    assert res_big.truncated is True
    assert res_big.advisoryVerdict is None
    assert streamed_chunks <= 5  # Stopped right as it crossed 256 KB, never read all 10 chunks!

    # 3. Non-HTML content rejected before body consumption
    async def apk_handler(*_args: Any):
        return httpx.Response(
            200,
            headers={"content-type": "application/vnd.android.package-archive"},
            content=b"PK\x03\x04...",
        )

    res_apk = asyncio.run(
        run_sandbox_inspection(
            "https://bad-download.example/update.apk",
            resolver=_fake_public_resolver(["93.184.216.34"]),
            transport_factory=_make_mock_transport(seen_calls, apk_handler),
        )
    )
    assert res_apk.status == "unsupported_content"
    assert res_apk.advisoryVerdict is None

    # 4. Separate non-leaking reporting for DNS failures vs TLS cert failures vs NAT64 public IPv4 preference
    def broken_dns(*_args: Any, **_kwargs: Any):
        raise socket.gaierror(8, "nodename nor servname provided")

    res_dns = asyncio.run(run_sandbox_inspection("https://missing-phish-site.xyz/", resolver=broken_dns))
    assert res_dns.status == "dns_error"
    assert res_dns.advisoryVerdict is None
    assert "tls" not in res_dns.blockedOrFailedReason.en.lower()

    async def tls_fail_handler(*_args: Any):
        try:
            raise ssl.SSLCertVerificationError(1, "hostname mismatch")
        except ssl.SSLError as ssl_err:
            raise httpx.ConnectError("TLS failed") from ssl_err

    res_tls = asyncio.run(
        run_sandbox_inspection(
            "https://bad-cert.example/",
            resolver=_fake_public_resolver(["93.184.216.34"]),
            transport_factory=_make_mock_transport(seen_calls, tls_fail_handler),
        )
    )
    assert res_tls.status == "tls_error"
    assert res_tls.advisoryVerdict is None
    assert "certificate" in res_tls.blockedOrFailedReason.en.lower()

    # macOS DNS64/NAT64 public IPv4 alongside synthesized 64:ff9b::/96 passes SSRF & pins native IPv4
    nat64_calls: list[tuple[str, str, int, str]] = []

    async def nat64_ok(*_args: Any):
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<title>OK</title>")

    res_nat64 = asyncio.run(
        run_sandbox_inspection(
            "https://cybercrime-example.gov.in/",
            resolver=_fake_public_resolver(["64:ff9b::2d7f:4bd2", "45.127.75.210"]),
            transport_factory=_make_mock_transport(nat64_calls, nat64_ok),
        )
    )
    assert res_nat64.status == "inspected"
    assert nat64_calls[0][3] == "45.127.75.210"


def test_sandbox_endpoint_no_persistence_no_logs_and_analyze_stays_zero_fetch(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    api_routes.sandbox_rate_limiter._hits.clear()
    app = create_app(Settings(sqlite_db_path=str(tmp_path / "sandbox_test.db")))
    secret_marker = "SECRET-PAGE-OTP-889911-DO-NOT-LOG-OR-SAVE"

    with TestClient(app) as tc:
        # 1. Ordinary /api/v1/analyze must NEVER trigger sandbox inspection
        with patch("app.core.sandbox_inspector.run_sandbox_inspection") as spy_sandbox:
            analyze_res = tc.post(
                "/api/v1/analyze",
                json={"input": "Visit https://example.com/hello for info", "language": "en"},
            )
            assert analyze_res.status_code == 200
            spy_sandbox.assert_not_called()

        before_count = tc.get("/api/v1/health").json()["storedHistoryCount"]

        # 2. Explicit POST /api/v1/sandbox/inspect works & never writes HTML to history or logs
        seen_calls: list[tuple[str, str, int, str]] = []

        async def mock_html(*_args: Any):
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text=f"<html><title>Test Safe Page</title><body><p>{secret_marker}</p></body></html>",
            )

        async def patched_inspect(raw_url: str, resolver=None, transport_factory=None):
            return await run_sandbox_inspection(
                raw_url=raw_url,
                resolver=_fake_public_resolver(["93.184.216.34"]),
                transport_factory=_make_mock_transport(seen_calls, mock_html),
            )

        with patch("app.api.routes.run_sandbox_inspection", side_effect=patched_inspect):
            with caplog.at_level(logging.INFO):
                sb_res = tc.post("/api/v1/sandbox/inspect", json={"url": "https://example.com/"})

        assert sb_res.status_code == 200
        body = sb_res.json()
        assert body["status"] == "inspected"
        assert secret_marker in body["visibleText"]
        assert secret_marker not in caplog.text

        # History count must remain unchanged (no inspected page saved to SQLite history)
        after_count = tc.get("/api/v1/health").json()["storedHistoryCount"]
        assert after_count == before_count
