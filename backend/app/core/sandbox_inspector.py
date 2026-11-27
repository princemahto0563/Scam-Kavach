from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import certifi
import httpcore
import httpx
from app.core.message_analyzer import analyze_message_phrases
from app.core.risk_scorer import calculate_calibrated_risk_score, classify_verdict
from app.core.security import NAT64_WELL_KNOWN_NET, is_internal_hostname, is_restricted_ip
from app.core.url_analyzer import analyze_single_url
from app.schemas.scan import (
    LocalizedText,
    RiskLevel,
    RuleHit,
    SandboxFormSummary,
    SandboxInspectResponse,
    SandboxInspectStatus,
    SandboxRedirectHop,
)


MAX_SANDBOX_BODY_BYTES = 256 * 1024  # 256 KB strict hard ceiling while streaming
MAX_SANDBOX_REDIRECTS = 3
ALLOWED_SANDBOX_PORTS = frozenset({80, 443})
ALLOWED_HTML_MIME_TYPES = frozenset({"text/html", "application/xhtml+xml"})
MAX_VISIBLE_TEXT_CHARS = 1500
MAX_TITLE_CHARS = 220
MAX_DESCRIPTION_CHARS = 420
CONNECT_TIMEOUT_SECONDS = 3.0
READ_TIMEOUT_SECONDS = 5.0
TOTAL_TIMEOUT_SECONDS = 10.0

STATIC_INSPECTOR_HEADERS = {
    "User-Agent": "ScamKavach-StaticInspector/0.2 (+static-text-only; no-js; zero-subresource)",
    "Accept": "text/html,application/xhtml+xml;q=0.9",
    "Accept-Language": "en-IN,en;q=0.9,hi;q=0.8",
}

STATIC_EXECUTION_POLICY = LocalizedText(
    en="Static inspection only — scripts and interactive content were not executed.",
    hi="केवल स्थिर (स्टैटिक) जाँच — कोई भी स्क्रिप्ट, मीडिया या इंटरैक्टिव सामग्री नहीं चलाई गई।",
)

SENSITIVE_INPUT_RE = re.compile(
    r"(?:otp|pin|cvv|card|pan\b|aadhaar|kyc|upi|passcode|password|mpin|account|netbanking)",
    re.IGNORECASE,
)

# Strictly fail closed with non-leaking messages (never expose private/internal IPs or topology)
FAILURE_REASONS: dict[str, LocalizedText] = {
    "blocked_ssrf": LocalizedText(
        en="Blocked by SSRF security guard: target or redirect points to a restricted, internal, metadata, or disallowed port/IP range. Never assume a blocked link is safe.",
        hi="SSRF सुरक्षा नीति द्वारा अवरुद्ध: लिंक या रीडायरेक्ट आंतरिक, लोकल, मेटाडेटा या अमान्य पोर्ट/IP की ओर इशारा कर रहा है। अवरुद्ध लिंक को सुरक्षित न मानें।",
    ),
    "invalid_url": LocalizedText(
        en="Invalid or unsupported URL: only public HTTP or HTTPS web addresses on ports 80/443 are inspected.",
        hi="अमान्य या असमर्थित लिंक: केवल पोर्ट 80/443 पर सार्वजनिक HTTP या HTTPS वेब पते ही जाँचे जा सकते हैं।",
    ),
    "redirect_limit": LocalizedText(
        en="Stopped inspection after exceeding the maximum limit of 3 redirects. Excessive redirect chains often disguise final phishing destinations.",
        hi="अधिकतम 3 रीडायरेक्ट सीमा पार होने के कारण जाँच रोक दी गई। कई बार रीडायरेक्ट श्रृंखला असली फ़िशिंग पेज को छिपाने के लिए उपयोग होती है।",
    ),
    "timeout": LocalizedText(
        en="Inspection timed out: remote server failed to respond within strict connection/read limits. Treat unreachable or hanging pages with caution.",
        hi="जाँच समय-सीमा समाप्त: रिमोट सर्वर ने तय सुरक्षा समय में उत्तर नहीं दिया। अनुपलब्ध या धीमे पेज से सावधान रहें।",
    ),
    "oversized": LocalizedText(
        en="Stopped downloading cleanly: page exceeded the strict 256 KB static inspection size limit.",
        hi="पेज आकार 256 KB की अधिकतम सुरक्षा सीमा से अधिक होने के कारण डाउनलोड तुरंत रोक दिया गया।",
    ),
    "unsupported_content": LocalizedText(
        en="Inspection stopped: target did not return an HTML webpage (non-HTML files, downloads, and binaries are rejected).",
        hi="जाँच रोकी गई: लिंक ने HTML वेबपेज नहीं लौटाया (केवल स्टैटिक HTML पेज ही पढ़े जाते हैं; डाउनलोड या बाइनरी फ़ाइलें अस्वीकार की जाती हैं)।",
    ),
    "dns_error": LocalizedText(
        en="DNS lookup failed: the domain does not exist or cannot currently be resolved (NXDOMAIN/unreachable). Unverified or inactive scam links should never be treated as safe.",
        hi="DNS जाँच विफल: यह डोमेन मौजूद नहीं है या अभी उपलब्ध नहीं है। अधूरी या अनुपलब्ध जाँच को सुरक्षित न मानें।",
    ),
    "tls_error": LocalizedText(
        en="TLS certificate verification failed (untrusted issuer, wrong hostname, or invalid/expired certificate). Treat this HTTPS website as unsafe.",
        hi="TLS प्रमाणपत्र सत्यापन विफल रहा (गलत होस्टनाम, अविश्वसनीय या समाप्त SSL प्रमाणपत्र)। इस HTTPS लिंक को असुरक्षित मानें।",
    ),
    "network_error": LocalizedText(
        en="Static inspection could not complete due to a remote connection refusal or network transfer error. Do not interpret a failed inspection as safe.",
        hi="कनेक्शन अस्वीकार या नेटवर्क त्रुटि के कारण स्टैटिक जाँच पूरी नहीं हो सकी। विफल जाँच को सुरक्षित न समझें।",
    ),
}


class SandboxInspectionError(Exception):
    """Structured non-sensitive inspection failure mapped to safe client responses."""

    def __init__(self, status: SandboxInspectStatus) -> None:
        super().__init__(status)
        self.status: SandboxInspectStatus = status


class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """
    Network backend wrapper for single-hop HTTP/HTTPS requests that connects TCP strictly
    to the pre-validated pinned IP address without re-invoking OS DNS (defeating DNS rebinding),
    while letting httpcore run TLS handshake + certificate hostname validation against expected_host.
    """

    def __init__(
        self,
        inner: httpcore.AsyncNetworkBackend,
        expected_host: str,
        pinned_ip: str,
        allowed_ports: frozenset[int] = ALLOWED_SANDBOX_PORTS,
    ) -> None:
        self._inner = inner
        self._expected_host = expected_host.lower().rstrip(".")
        self._pinned_ip = pinned_ip
        self._allowed_ports = allowed_ports

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        normalized = host.strip("[]").lower().rstrip(".")
        if normalized != self._expected_host or port not in self._allowed_ports:
            raise SandboxInspectionError("blocked_ssrf")
        if is_restricted_ip(self._pinned_ip):
            raise SandboxInspectionError("blocked_ssrf")
        return await self._inner.connect_tcp(
            self._pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SandboxInspectionError("blocked_ssrf")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


ResolverFn = Callable[[str, int, int, int], list[Any]]
TransportFactory = Callable[[str, int, str, ssl.SSLContext], httpx.AsyncBaseTransport]


def _default_getaddrinfo(host: str, port: int, family: int = 0, type: int = socket.SOCK_STREAM) -> list[Any]:
    return socket.getaddrinfo(host, port, family=family, type=type)


def _create_pinned_transport(
    expected_host: str,
    port: int,
    pinned_ip: str,
    ssl_ctx: ssl.SSLContext,
) -> httpx.AsyncBaseTransport:
    del port
    transport = httpx.AsyncHTTPTransport(
        verify=ssl_ctx,
        http2=False,
        retries=0,
        trust_env=False,
        limits=httpx.Limits(max_connections=2, max_keepalive_connections=0),
    )
    pool = getattr(transport, "_pool", None)
    inner_backend = getattr(pool, "_network_backend", None)
    if pool is None or inner_backend is None:
        raise SandboxInspectionError("network_error")
    pool._network_backend = _PinnedAsyncNetworkBackend(
        inner=inner_backend,
        expected_host=expected_host,
        pinned_ip=pinned_ip,
    )
    return transport


def validate_and_resolve_sandbox_target(
    raw_url: str,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[str, str, int, str]:
    """
    Validate an HTTP/HTTPS URL strictly, check ports (80/443), reject internal/private/metadata/
    obfuscated IPs and hostnames, resolve DNS once, ensure EVERY returned IP is publicly global,
    and return (clean_url, ascii_host, target_port, pinned_ip).
    """
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > 2048 or any(ch.isspace() for ch in cleaned) or "\\" in cleaned:
        raise SandboxInspectionError("invalid_url")

    try:
        parsed = urlparse(cleaned)
    except ValueError as exc:
        raise SandboxInspectionError("invalid_url") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SandboxInspectionError("blocked_ssrf" if parsed.scheme else "invalid_url")

    if parsed.username is not None or parsed.password is not None:
        raise SandboxInspectionError("invalid_url")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SandboxInspectionError("blocked_ssrf") from exc

    if explicit_port is not None and explicit_port not in ALLOWED_SANDBOX_PORTS:
        raise SandboxInspectionError("blocked_ssrf")

    target_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    raw_host = (parsed.hostname or "").strip("[]").strip().lower().rstrip(".")
    if not raw_host or len(raw_host) > 253:
        raise SandboxInspectionError("invalid_url")
    if "%" in raw_host:
        raise SandboxInspectionError("blocked_ssrf")

    if is_internal_hostname(raw_host):
        raise SandboxInspectionError("blocked_ssrf")

    # Direct public IP literal check (private/loopback/link-local already caught above)
    try:
        ip_literal = ipaddress.ip_address(raw_host)
        if is_restricted_ip(str(ip_literal)):
            raise SandboxInspectionError("blocked_ssrf")
        return cleaned, raw_host, target_port, str(ip_literal)
    except ValueError:
        pass

    try:
        ascii_host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise SandboxInspectionError("invalid_url") from exc

    if "." not in ascii_host or ascii_host.startswith("-") or ".." in ascii_host:
        raise SandboxInspectionError("invalid_url")

    if is_internal_hostname(ascii_host):
        raise SandboxInspectionError("blocked_ssrf")

    resolve_fn = resolver or _default_getaddrinfo
    try:
        addr_info = resolve_fn(ascii_host, target_port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SandboxInspectionError("dns_error") from exc
    except OSError as exc:
        raise SandboxInspectionError("network_error") from exc

    resolved_ips: list[str] = []
    for entry in addr_info:
        if not isinstance(entry, (tuple, list)) or len(entry) < 5:
            continue
        sockaddr = entry[4]
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if is_restricted_ip(ip_str):
            # Fail closed even on mixed public+private DNS answers
            raise SandboxInspectionError("blocked_ssrf")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SandboxInspectionError("dns_error")

    # Prefer direct public IPv4 first, then native non-NAT64 public IPv6, falling back to NAT64 only if needed
    ipv4_candidates = [ip for ip in resolved_ips if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)]
    native_v6 = [
        ip
        for ip in resolved_ips
        if isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)
        and ipaddress.ip_address(ip) not in NAT64_WELL_KNOWN_NET
    ]
    preferred_ip = ipv4_candidates[0] if ipv4_candidates else (native_v6[0] if native_v6 else resolved_ips[0])

    return cleaned, ascii_host, target_port, preferred_ip


def _classify_transport_exception(exc: BaseException) -> SandboxInspectStatus:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLError):
            return "tls_error"
        if isinstance(cur, socket.gaierror):
            return "dns_error"
        msg = str(cur).lower()
        if "certificate verify failed" in msg or "ssl" in type(cur).__name__.lower():
            return "tls_error"
        cur = cur.__cause__ or cur.__context__
    return "network_error"


def _extract_static_html_and_advisory(
    html_text: str,
    final_url: str,
) -> tuple[
    str | None,
    str | None,
    str | None,
    list[SandboxFormSummary],
    int,
    int,
    bool,
    RiskLevel,
    list[RuleHit],
    LocalizedText,
]:
    soup = BeautifulSoup(html_text, "html.parser")

    script_count = len(soup.find_all("script"))
    iframe_count = len(soup.find_all("iframe"))

    meta_refresh = False
    for m in soup.find_all("meta"):
        http_eq = str(m.get("http-equiv", "")).strip().lower()
        if http_eq == "refresh":
            meta_refresh = True
            break

    title_str: str | None = None
    if soup.title and soup.title.string:
        collapsed_title = " ".join(soup.title.string.split()).strip()
        if collapsed_title:
            title_str = collapsed_title[:MAX_TITLE_CHARS]

    desc_str: str | None = None
    for m in soup.find_all("meta"):
        name_attr = str(m.get("name", "")).strip().lower()
        prop_attr = str(m.get("property", "")).strip().lower()
        if name_attr == "description" or prop_attr == "og:description":
            content = " ".join(str(m.get("content", "")).split()).strip()
            if content:
                desc_str = content[:MAX_DESCRIPTION_CHARS]
                break

    # Extract form metadata BEFORE removing form controls, never submit or alter forms
    form_summaries: list[SandboxFormSummary] = []
    all_forms = soup.find_all("form")
    final_host = (urlparse(final_url).hostname or "").lower()
    has_cross_origin_form = False
    any_password_form = False
    any_sensitive_form = False

    for form in all_forms[:10]:
        method = str(form.get("method", "GET")).strip().upper() or "GET"
        raw_action = str(form.get("action", "")).strip()
        resolved_action = urljoin(final_url, raw_action) if raw_action else final_url
        action_host = (urlparse(resolved_action).hostname or "").lower()
        if raw_action and action_host and final_host and action_host != final_host:
            has_cross_origin_form = True

        has_pw = False
        has_sensitive = False
        hints: list[str] = []
        for inp in form.find_all(["input", "select", "textarea"])[:20]:
            itype = str(inp.get("type", "text")).strip().lower()
            iname = " ".join(
                str(inp.get(attr, "") or "") for attr in ("name", "id", "placeholder", "aria-label")
            ).strip()
            if itype == "password":
                has_pw = True
                any_password_form = True
            if SENSITIVE_INPUT_RE.search(iname) or itype == "password":
                has_sensitive = True
                any_sensitive_form = True
                hint_label = iname.split()[0][:32] if iname else itype
                if hint_label and hint_label not in hints:
                    hints.append(hint_label)

        form_summaries.append(
            SandboxFormSummary(
                method=method[:12],
                action=resolved_action[:300],
                hasPasswordField=has_pw,
                hasSensitiveField=has_sensitive,
                fieldHints=hints[:6],
            )
        )

    # Remove executable / non-visible containers completely before reading static text
    for tag in soup(["script", "style", "noscript", "template", "iframe", "object", "embed", "svg"]):
        tag.decompose()

    raw_visible = " ".join(soup.get_text(" ", strip=True).split()).strip()
    visible_text = raw_visible[:MAX_VISIBLE_TEXT_CHARS] if raw_visible else None

    # Advisory deterministic rule check on final URL + static visible text + form structure
    advisory_hits: list[RuleHit] = []
    seen_ids: set[str] = set()

    _, url_hits, _ = analyze_single_url(final_url)
    for h in url_hits:
        if h.id not in seen_ids:
            seen_ids.add(h.id)
            advisory_hits.append(h)

    advisory_corpus = "\n".join(part for part in (title_str, desc_str, visible_text) if part)
    if advisory_corpus:
        phrase_hits, _ = analyze_message_phrases(advisory_corpus)
        for h in phrase_hits:
            if h.id not in seen_ids:
                seen_ids.add(h.id)
                advisory_hits.append(h)

    if any_password_form or any_sensitive_form:
        is_http_form = urlparse(final_url).scheme.lower() == "http"
        advisory_hits.append(
            RuleHit(
                id="sandbox-credential-form",
                name=LocalizedText(
                    en="Interactive Login / Sensitive Data Form Detected",
                    hi="पेज पर लॉगिन या संवेदनशील जानकारी फॉर्म मिला",
                ),
                source="language",
                severity="high" if (is_http_form or has_cross_origin_form) else "medium",
                points=28 if (is_http_form or has_cross_origin_form) else 20,
                explanation=LocalizedText(
                    en=(
                        "Static HTML contains password, OTP, PIN, or KYC input fields"
                        + (" posting over insecure HTTP or to an external domain." if (is_http_form or has_cross_origin_form) else ".")
                    ),
                    hi=(
                        "वेबपेज के HTML में पासवर्ड, OTP, PIN या KYC दर्ज करने वाले फ़ील्ड हैं"
                        + (" जो असुरक्षित HTTP या किसी बाहरी डोमेन पर डेटा भेजते हैं।" if (is_http_form or has_cross_origin_form) else "।")
                    ),
                ),
            )
        )

    score = calculate_calibrated_risk_score(advisory_hits)
    verdict = classify_verdict(score, advisory_hits)
    if verdict == "DANGEROUS":
        summary = LocalizedText(
            en="High-risk phishing or credential-harvesting cues found in the static HTML content. Do not open this page or enter details.",
            hi="स्टैटिक HTML सामग्री में गंभीर फ़िशिंग या डेटा चोरी के संकेत मिले हैं। इस वेबसाइट को न खोलें और कोई जानकारी न भरें।",
        )
    elif verdict == "SUSPICIOUS":
        summary = LocalizedText(
            en="Suspicious cues or sensitive input forms appear in the static HTML. Verify independently on the official website before trusting.",
            hi="स्टैटिक HTML में संदिग्ध संकेत या संवेदनशील फॉर्म मिले हैं। भरोसा करने से पहले आधिकारिक वेबसाइट से अलग से पुष्टि करें।",
        )
    else:
        summary = LocalizedText(
            en="No obvious scam wording or risky HTML forms appeared in static text, which does NOT guarantee safety because client-side scripts did not run.",
            hi="स्टैटिक टेक्स्ट में कोई स्पष्ट स्कैम शब्द या संदिग्ध फॉर्म नहीं मिला, लेकिन यह पूर्ण सुरक्षा की गारंटी नहीं है क्योंकि स्क्रिप्ट्स नहीं चलाई गईं।",
        )

    return (
        title_str,
        desc_str,
        visible_text,
        form_summaries,
        len(all_forms),
        script_count,
        iframe_count,
        meta_refresh,
        verdict,
        advisory_hits,
        summary,
    )


async def run_sandbox_inspection(
    raw_url: str,
    resolver: Callable[..., list[Any]] | None = None,
    transport_factory: TransportFactory | None = None,
) -> SandboxInspectResponse:
    """
    Opt-in, zero-execution, SSRF-hardened static HTTP/HTML inspector.
    Pins DNS-resolved public IPs before socket connect, preserves TLS SNI validation,
    revalidates max 3 redirects, enforces 256 KB streaming cap & strict timeouts,
    extracts plain text via BeautifulSoup, and never executes JavaScript or persists page contents.
    """
    t0 = time.perf_counter()
    inspected_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    ssl_ctx = ssl.create_default_context(cafile=certifi.where())
    ssl_ctx.check_hostname = True
    ssl_ctx.verify_mode = ssl.CERT_REQUIRED

    redirect_chain: list[SandboxRedirectHop] = []

    def _build_failure(
        status: SandboxInspectStatus,
        http_status: int | None = None,
        content_type: str | None = None,
        bytes_read: int = 0,
    ) -> SandboxInspectResponse:
        return SandboxInspectResponse(
            requestedUrl=raw_url.strip(),
            finalUrl=None,
            status=status,
            httpStatus=http_status,
            contentType=content_type,
            bytesRead=bytes_read,
            truncated=status == "oversized",
            inspectedAt=inspected_at,
            durationMs=round((time.perf_counter() - t0) * 1000.0, 2),
            executionPolicyNote=STATIC_EXECUTION_POLICY,
            blockedOrFailedReason=FAILURE_REASONS[status],
            redirectChain=redirect_chain,
            advisoryVerdict=None,
            advisorySignals=[],
            advisorySummary=None,
        )

    async def _execute_hops() -> SandboxInspectResponse:
        current_url, ascii_host, target_port, pinned_ip = validate_and_resolve_sandbox_target(
            raw_url, resolver=resolver
        )
        factory = transport_factory or _create_pinned_transport

        for hop in range(MAX_SANDBOX_REDIRECTS + 1):
            hop_transport = factory(ascii_host, target_port, pinned_ip, ssl_ctx)
            timeout_cfg = httpx.Timeout(
                connect=CONNECT_TIMEOUT_SECONDS,
                read=READ_TIMEOUT_SECONDS,
                write=CONNECT_TIMEOUT_SECONDS,
                pool=CONNECT_TIMEOUT_SECONDS,
            )
            async with httpx.AsyncClient(
                transport=hop_transport,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout_cfg,
            ) as client:
                async with client.stream("GET", current_url, headers=STATIC_INSPECTOR_HEADERS) as resp:
                    status_code = resp.status_code
                    if 300 <= status_code < 400:
                        loc = resp.headers.get("location")
                        if not loc:
                            return _build_failure("network_error", http_status=status_code)
                        if hop >= MAX_SANDBOX_REDIRECTS:
                            redirect_chain.append(
                                SandboxRedirectHop(step=hop + 1, url=current_url[:300], statusCode=status_code)
                            )
                            return _build_failure("redirect_limit", http_status=status_code)

                        next_candidate = urljoin(current_url, loc.strip())
                        redirect_chain.append(
                            SandboxRedirectHop(step=hop + 1, url=current_url[:300], statusCode=status_code)
                        )
                        current_url, ascii_host, target_port, pinned_ip = validate_and_resolve_sandbox_target(
                            next_candidate, resolver=resolver
                        )
                        continue

                    raw_ctype = resp.headers.get("content-type", "")
                    mime_type = raw_ctype.split(";", 1)[0].strip().lower()
                    if mime_type not in ALLOWED_HTML_MIME_TYPES:
                        return _build_failure(
                            "unsupported_content",
                            http_status=status_code,
                            content_type=mime_type or "unknown",
                        )

                    content_len_hdr = resp.headers.get("content-length")
                    if content_len_hdr:
                        try:
                            if int(content_len_hdr.strip()) > MAX_SANDBOX_BODY_BYTES:
                                return _build_failure(
                                    "oversized",
                                    http_status=status_code,
                                    content_type=mime_type,
                                )
                        except ValueError:
                            pass

                    chunks = bytearray()
                    async for chunk in resp.aiter_bytes(chunk_size=16384):
                        chunks.extend(chunk)
                        if len(chunks) > MAX_SANDBOX_BODY_BYTES or resp.num_bytes_downloaded > MAX_SANDBOX_BODY_BYTES:
                            return _build_failure(
                                "oversized",
                                http_status=status_code,
                                content_type=mime_type,
                                bytes_read=min(len(chunks), MAX_SANDBOX_BODY_BYTES),
                            )

                    raw_bytes = bytes(chunks)
                    encoding = resp.charset_encoding or "utf-8"
                    try:
                        html_text = raw_bytes.decode(encoding, errors="replace")
                    except LookupError:
                        html_text = raw_bytes.decode("utf-8", errors="replace")

                    (
                        title_str,
                        desc_str,
                        visible_text,
                        forms,
                        form_count,
                        script_count,
                        iframe_count,
                        meta_refresh,
                        verdict,
                        advisory_hits,
                        summary,
                    ) = _extract_static_html_and_advisory(html_text, current_url)

                    return SandboxInspectResponse(
                        requestedUrl=raw_url.strip(),
                        finalUrl=current_url,
                        status="inspected",
                        httpStatus=status_code,
                        contentType=mime_type,
                        bytesRead=len(raw_bytes),
                        truncated=False,
                        inspectedAt=inspected_at,
                        durationMs=round((time.perf_counter() - t0) * 1000.0, 2),
                        executionPolicyNote=STATIC_EXECUTION_POLICY,
                        blockedOrFailedReason=None,
                        pageTitle=title_str,
                        metaDescription=desc_str,
                        visibleText=visible_text,
                        redirectChain=redirect_chain,
                        forms=forms,
                        formCount=form_count,
                        scriptTagCount=script_count,
                        iframeCount=iframe_count,
                        metaRefreshPresent=meta_refresh,
                        advisoryVerdict=verdict,
                        advisorySignals=advisory_hits,
                        advisorySummary=summary,
                    )

        return _build_failure("redirect_limit")

    try:
        return await asyncio.wait_for(_execute_hops(), timeout=TOTAL_TIMEOUT_SECONDS)
    except SandboxInspectionError as exc:
        return _build_failure(exc.status)
    except (asyncio.TimeoutError, httpx.TimeoutException):
        return _build_failure("timeout")
    except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
        return _build_failure(_classify_transport_exception(exc))
