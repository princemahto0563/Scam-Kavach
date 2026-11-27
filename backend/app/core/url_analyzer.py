import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse
import tldextract
from app.core.reputation import check_passive_reputation
from app.core.security import is_internal_hostname
from app.schemas.scan import LocalizedText, RedPenCategory, RuleHit, UrlAnatomy


# Strictly offline Public Suffix List lookup (never triggers outbound HTTP downloads)
OFFLINE_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


@dataclass(frozen=True)
class BrandInfo:
    keyword: str
    brand_name: str
    official_domains: tuple[str, ...]


KNOWN_BRANDS: tuple[BrandInfo, ...] = (
    BrandInfo("sbi", "State Bank of India (SBI)", ("sbi.co.in", "onlinesbi.sbi", "sbi.co")),
    BrandInfo("yono", "SBI YONO", ("sbi.co.in", "onlinesbi.sbi")),
    BrandInfo("hdfc", "HDFC Bank", ("hdfcbank.com",)),
    BrandInfo("icici", "ICICI Bank", ("icicibank.com",)),
    BrandInfo("axis", "Axis Bank", ("axisbank.com",)),
    BrandInfo("indiapost", "India Post", ("indiapost.gov.in",)),
    BrandInfo("paytm", "Paytm", ("paytm.com",)),
    BrandInfo("phonepe", "PhonePe", ("phonepe.com",)),
    BrandInfo("npci", "NPCI / UPI", ("npci.org.in",)),
    BrandInfo("bhim", "BHIM UPI", ("bhimupi.org.in", "npci.org.in")),
    BrandInfo("amazon", "Amazon India", ("amazon.in", "amazon.com")),
    BrandInfo("tcs", "TCS", ("tcs.com",)),
    BrandInfo("trai", "TRAI", ("trai.gov.in",)),
    BrandInfo("kbc", "KBC / Sony", ("sonyliv.com",)),
)

TYPOSQUAT_TARGETS: tuple[tuple[str, str, str], ...] = (
    ("hdfcbank", "HDFC Bank", "hdfcbank.com"),
    ("icicibank", "ICICI Bank", "icicibank.com"),
    ("axisbank", "Axis Bank", "axisbank.com"),
    ("indiapost", "India Post", "indiapost.gov.in"),
    ("onlinesbi", "State Bank of India (SBI)", "onlinesbi.sbi"),
    ("paytm", "Paytm", "paytm.com"),
    ("phonepe", "PhonePe", "phonepe.com"),
    ("amazon", "Amazon India", "amazon.in"),
)

RISKY_TLDS = frozenset({
    "xyz", "top", "icu", "pw", "buzz", "click", "tk", "ml", "ga", "cf", "gq",
    "work", "loan", "shop", "club",
})

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "ow.ly",
    "shorturl.at", "goo.gl",
})

OFFICIAL_SAFE_DOMAINS = frozenset({
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "indiapost.gov.in", "npci.org.in", "bhimupi.org.in", "cybercrime.gov.in",
    "sancharsaathi.gov.in", "trai.gov.in", "rbi.org.in", "amazon.in", "tcs.com",
    "paytm.com", "phonepe.com", "google.com", "sonyliv.com",
})

URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"')]+|www\.[^\s<>\"')]+|\b(?:[a-z0-9-]+\.)+(?:co\.in|gov\.in|org\.in|ac\.in|net\.in|com|in|org|net|xyz|top|icu|pw|buzz|click|tk|ml|ga|cf|gq|ly|gd|io|me|info|biz|sbi)(?:/[^\s<>\"')]*)?)",
    re.IGNORECASE,
)

BROKEN_SCHEME_REGEX = re.compile(r"https?://[^\s]*", re.IGNORECASE)


def strip_trailing_punctuation(raw: str) -> str:
    return raw.rstrip(".,;:!?)")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_candidate_urls(text: str) -> list[str]:
    matches = URL_REGEX.findall(text)
    if matches:
        return [strip_trailing_punctuation(m) for m in matches if strip_trailing_punctuation(m)]
    broken = BROKEN_SCHEME_REGEX.findall(text)
    return [strip_trailing_punctuation(m) for m in broken if strip_trailing_punctuation(m)]


def detect_input_type(text: str) -> str:
    trimmed = text.strip()
    if not trimmed:
        return "empty"
    urls = URL_REGEX.findall(trimmed)
    if not urls:
        return "message"
    without_urls = URL_REGEX.sub("", trimmed).strip()
    return "url" if len(without_urls) < 6 else "mixed"


@dataclass
class UrlAnnotationDraft:
    raw_url: str
    category: RedPenCategory
    category_label: LocalizedText
    why_suspicious: LocalizedText
    potential_impact: LocalizedText
    recommended_action: LocalizedText
    severity: str


def _is_ip_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def analyze_single_url(raw_url: str) -> tuple[UrlAnatomy, list[RuleHit], UrlAnnotationDraft | None]:
    cleaned = strip_trailing_punctuation(raw_url)
    has_explicit_scheme = bool(re.match(r"^https?://", cleaned, re.IGNORECASE))
    normalized = cleaned if has_explicit_scheme else f"https://{cleaned}"

    try:
        parsed = urlparse(normalized)
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            raise ValueError("Missing hostname")
    except ValueError:
        malformed_rule = RuleHit(
            id="url-malformed",
            name=LocalizedText(en="Malformed / Obfuscated URL", hi="अस्पष्ट या टूटा हुआ लिंक"),
            source="url",
            severity="medium",
            points=22,
            explanation=LocalizedText(
                en="The URL syntax is malformed or incomplete, which can occur in broken or obfuscated links.",
                hi="इस लिंक की बनावट अधूरी या असामान्य है, जो संदिग्ध या छिपे हुए लिंक में देखी जाती है।",
            ),
        )
        anatomy = UrlAnatomy(
            rawUrl=cleaned,
            scheme="unknown",
            subdomain=None,
            registeredDomain=cleaned,
            tld="",
            path="/",
            suspiciousParams=[],
            isPunycode="xn--" in cleaned.lower(),
            hasApkExtension=".apk" in cleaned.lower(),
            reputationStatus="unavailable",
            notes=[
                LocalizedText(
                    en="Malformed or obfuscated URL structure.",
                    hi="अस्पष्ट या असामान्य लिंक संरचना।",
                )
            ],
        )
        draft = UrlAnnotationDraft(
            raw_url=cleaned,
            category="fake_domain",
            category_label=LocalizedText(en="Malformed Link", hi="असामान्य लिंक"),
            why_suspicious=malformed_rule.explanation,
            potential_impact=LocalizedText(
                en="Malformed links may disguise redirection tricks or copy-paste tampering.",
                hi="असामान्य लिंक में रीडायरेक्ट या धोखेबाज़ी छिपी हो सकती है।",
            ),
            recommended_action=LocalizedText(
                en="Do not attempt to fix or open incomplete links from unknown senders.",
                hi="अनजान स्रोत से आए अधूरे लिंक को सुधारने या खोलने की कोशिश न करें।",
            ),
            severity="medium",
        )
        return anatomy, [malformed_rule], draft

    scheme = parsed.scheme.lower() if has_explicit_scheme else "unspecified"
    is_ip = _is_ip_host(hostname)

    if is_ip:
        subdomain = None
        registered_domain = hostname
        tld = "IPv4" if "." in hostname else "IPv6"
        full_root_domain = hostname
    else:
        ext = OFFLINE_TLD_EXTRACT(hostname)
        subdomain = ext.subdomain or None
        registered_domain = ext.domain or hostname
        tld = ext.suffix or ""
        full_root_domain = f"{registered_domain}.{tld}" if tld else registered_domain

    is_official_safe = full_root_domain in OFFICIAL_SAFE_DOMAINS
    is_http_only = has_explicit_scheme and scheme == "http"
    is_punycode = "xn--" in hostname
    is_shortener = hostname in URL_SHORTENERS or full_root_domain in URL_SHORTENERS
    path_with_query = f"{parsed.path or '/'}{f'?{parsed.query}' if parsed.query else ''}"
    has_apk = parsed.path.lower().endswith(".apk")
    is_risky_tld = tld in RISKY_TLDS
    is_internal_target = is_internal_hostname(hostname)

    suspicious_params: list[str] = []
    for key, values in parse_qs(parsed.query, keep_blank_values=True).items():
        for val in values:
            if re.search(r"redirect|next|token|otp|pin|code|verify|id|reward|auth", key, re.I) or "http" in val.lower():
                suspicious_params.append(f"{key}={val}")

    matched_brand: BrandInfo | None = None
    typosquat_target: tuple[str, str] | None = None
    if not is_official_safe:
        combined_target = f"{hostname}{parsed.path}".lower()
        for brand in KNOWN_BRANDS:
            if brand.keyword in combined_target:
                matched_brand = brand
                break

        if not matched_brand and registered_domain and not is_ip:
            clean_label = registered_domain.replace("0", "o").replace("1", "l").replace("-", "")
            for target_label, target_brand_name, target_official in TYPOSQUAT_TARGETS:
                dist = _levenshtein(clean_label, target_label)
                if 0 < dist <= 2 or (clean_label == target_label and registered_domain != target_label):
                    typosquat_target = (target_brand_name, target_official)
                    break

    url_rules: list[RuleHit] = []
    notes: list[LocalizedText] = []

    if is_ip:
        url_rules.append(
            RuleHit(
                id="url-ip-host",
                name=LocalizedText(en="Raw IP Address Host", hi="सीधे IP पते वाला लिंक"),
                source="url",
                severity="high",
                points=38,
                explanation=LocalizedText(
                    en="Legitimate banks and government portals never serve login pages from a raw IP address.",
                    hi="असली बैंक या सरकारी वेबसाइटें कभी भी सीधे नंबर वाले IP पते पर लॉगिन पेज नहीं चलातीं।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Uses raw IP address instead of a registered domain.",
                hi="पंजीकृत डोमेन के बजाय कच्चे IP पते का उपयोग।",
            )
        )

    if is_internal_target:
        url_rules.append(
            RuleHit(
                id="url-internal-ssrf-target",
                name=LocalizedText(
                    en="Internal / Restricted Network Hostname",
                    hi="आंतरिक या प्रतिबंधित नेटवर्क पता",
                ),
                source="url",
                severity="high",
                points=36,
                explanation=LocalizedText(
                    en="Points to a private, loopback, or local/internal address (blocked by zero-fetch SSRF policy).",
                    hi="यह किसी निजी, लोकल या आंतरिक नेटवर्क पते की ओर इशारा करता है (सुरक्षा कारणों से इसे कभी खोला नहीं जाता)।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Targets local/private/internal infrastructure; never fetched.",
                hi="लोकल या निजी नेटवर्क पते की ओर इशारा; इसे कभी फ़ेच नहीं किया जाता।",
            )
        )

    if is_punycode:
        url_rules.append(
            RuleHit(
                id="url-punycode",
                name=LocalizedText(en="Punycode Homograph (xn--)", hi="प्यूनीकोड नकली अक्षर (xn--)"),
                source="url",
                severity="high",
                points=38,
                explanation=LocalizedText(
                    en="Uses Punycode (xn--) encoding often abused to disguise foreign look-alike characters as trusted brands.",
                    hi="इसमें xn-- प्यूनीकोड एन्कोडिंग है, जिसका उपयोग अक्सर मिलते-जुलते विदेशी अक्षरों से नकली डोमेन बनाने में होता है।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Contains xn-- Punycode encoding.",
                hi="इसमें xn-- प्यूनीकोड एन्कोडिंग मौजूद है।",
            )
        )

    if has_apk:
        url_rules.append(
            RuleHit(
                id="url-apk-download",
                name=LocalizedText(en="Android APK Sideload Link", hi="खतरनाक Android APK लिंक"),
                source="url",
                severity="high",
                points=42,
                explanation=LocalizedText(
                    en="Direct .apk downloads outside Google Play Store are a major vector for OTP-stealing malware.",
                    hi="Google Play Store के बाहर .apk ऐप डाउनलोड करवाना OTP चुराने वाले मैलवेयर का बड़ा तरीका है।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Points directly to an Android .apk installer.",
                hi="सीधे Android .apk फ़ाइल डाउनलोड की ओर इशारा करता है।",
            )
        )

    impersonated_name: str | None = None
    legitimate_domain: str | None = None

    if matched_brand:
        impersonated_name = matched_brand.brand_name
        legitimate_domain = matched_brand.official_domains[0]
        url_rules.append(
            RuleHit(
                id="url-brand-impersonation",
                name=LocalizedText(
                    en=f"Look-Alike Brand Impersonation ({matched_brand.brand_name})",
                    hi=f"नकली ब्रांड प्रतिरूपण ({matched_brand.brand_name})",
                ),
                source="url",
                severity="high",
                points=36,
                explanation=LocalizedText(
                    en=f'Contains "{matched_brand.keyword}" inside an unofficial domain ({full_root_domain}) instead of {legitimate_domain}.',
                    hi=f'असली डोमेन ({legitimate_domain}) के बजाय नकली डोमेन ({full_root_domain}) में "{matched_brand.keyword}" नाम का उपयोग किया गया है।',
                ),
            )
        )
        notes.append(
            LocalizedText(
                en=f"Impersonates {matched_brand.brand_name}; official site is {legitimate_domain}.",
                hi=f"{matched_brand.brand_name} की नकल करता है; असली साइट {legitimate_domain} है।",
            )
        )
    elif typosquat_target:
        impersonated_name, legitimate_domain = typosquat_target
        url_rules.append(
            RuleHit(
                id="url-typosquatting",
                name=LocalizedText(
                    en=f"Typosquatted Look-Alike Domain ({impersonated_name})",
                    hi=f"मिलता-जुलता नकली डोमेन ({impersonated_name})",
                ),
                source="url",
                severity="high",
                points=34,
                explanation=LocalizedText(
                    en=f"Domain '{full_root_domain}' closely mimics '{legitimate_domain}' using character substitution or typo tricks.",
                    hi=f"डोमेन '{full_root_domain}' अक्षरों में हल्का बदलाव कर असली साइट '{legitimate_domain}' की नकल करता है।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en=f"Visually mimics {legitimate_domain}.",
                hi=f"दिखने में {legitimate_domain} की नकल करता है।",
            )
        )

    if is_risky_tld and not is_official_safe:
        url_rules.append(
            RuleHit(
                id="url-risky-tld",
                name=LocalizedText(
                    en=f"High-Risk Disposable TLD (.{tld})",
                    hi=f"संदिग्ध सस्ता डोमेन एक्सटेंशन (.{tld})",
                ),
                source="url",
                severity="medium",
                points=22,
                explanation=LocalizedText(
                    en=f"Disposable TLDs like .{tld} are heavily abused for temporary phishing pages.",
                    hi=f".{tld} जैसे सस्ते और अस्थायी डोमेन एक्सटेंशन का उपयोग फिशिंग वेबसाइटों में बहुत अधिक होता है।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en=f"Uses .{tld}, frequently seen in disposable scam links.",
                hi=f"अस्थायी स्कैम लिंक में प्रचलित .{tld} एक्सटेंशन।",
            )
        )

    if not is_official_safe and (matched_brand or typosquat_target) and re.search(
        r"/(login|verify|kyc|signin|update|refund|claim|reward|pay)", parsed.path, re.I
    ):
        url_rules.append(
            RuleHit(
                id="url-credential-path",
                name=LocalizedText(
                    en="Credential / KYC Harvesting Path",
                    hi="लॉगिन / KYC डेटा चोरी वाला पाथ",
                ),
                source="url",
                severity="high",
                points=24,
                explanation=LocalizedText(
                    en=f"Combines a look-alike domain with a sensitive action path ({parsed.path}).",
                    hi=f"नकली डोमेन के साथ संवेदनशील लॉगिन या सत्यापन पाथ ({parsed.path}) जोड़ा गया है।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en=f'Contains sensitive path "{parsed.path}" on an unofficial domain.',
                hi=f'अनौपचारिक डोमेन पर संवेदनशील पाथ "{parsed.path}" मौजूद है।',
            )
        )

    if is_shortener:
        url_rules.append(
            RuleHit(
                id="url-shortener",
                name=LocalizedText(en="Obfuscated Shortened Link", hi="छिपा हुआ छोटा लिंक (Shortener)"),
                source="url",
                severity="medium",
                points=26,
                explanation=LocalizedText(
                    en="URL shorteners hide the final destination domain until clicked.",
                    hi="छोटे किए गए लिंक असली गंतव्य वेबसाइट को तब तक छिपाकर रखते हैं जब तक आप क्लिक न करें।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Shortened URL conceals real destination.",
                hi="छोटा लिंक असली वेबसाइट का पता छिपाता है।",
            )
        )

    if is_http_only and not is_official_safe:
        url_rules.append(
            RuleHit(
                id="url-http-insecure",
                name=LocalizedText(en="Unencrypted HTTP Link", hi="असुरक्षित HTTP कनेक्शन"),
                source="url",
                severity="medium",
                points=18,
                explanation=LocalizedText(
                    en="Uses plain http:// without TLS encryption—no legitimate bank login uses unencrypted HTTP.",
                    hi="यह बिना सुरक्षा प्रमाणपत्र (HTTP) का उपयोग करता है—कोई भी असली बैंक असुरक्षित HTTP का उपयोग नहीं करता।",
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Unencrypted http:// protocol.",
                hi="बिना एन्क्रिप्शन वाला http:// प्रोटोकॉल।",
            )
        )

    if subdomain and len(subdomain.split(".")) >= 2 and not is_official_safe:
        url_rules.append(
            RuleHit(
                id="url-deep-subdomain",
                name=LocalizedText(
                    en="Multi-Level Subdomain Nesting",
                    hi="जटिल और बहु-स्तरीय सबडोमेन",
                ),
                source="url",
                severity="medium",
                points=18,
                explanation=LocalizedText(
                    en="Uses stacked subdomains to push the true root domain to the right and mislead mobile readers.",
                    hi="मोबाइल स्क्रीन पर असली डोमेन को छिपाने के लिए कई सबडोमेन जोड़े गए हैं।",
                ),
            )
        )

    if not is_official_safe and (
        (
            re.search(
                r"^/(?:win|prize|claim|reward|bonus|lucky|giveaway|gift|offer|qr)(?:/|$)",
                parsed.path,
                re.I,
            )
            and (bool(parsed.query) or len(hostname.split(".")) >= 3)
        )
        or (
            len(suspicious_params) >= 1
            and bool(re.search(r"redirect|token|otp|verify|reward|claim|ctrack|tid", parsed.query, re.I))
            and len(parsed.query) >= 24
        )
    ):
        url_rules.append(
            RuleHit(
                id="url-lure-tracking",
                name=LocalizedText(
                    en="Tracked Prize / Redirect Lure URL",
                    hi="इनाम पथ / ट्रैकिंग रीडायरेक्ट लिंक",
                ),
                source="url",
                severity="medium",
                points=26,
                explanation=LocalizedText(
                    en=f'Uses a giveaway/redirect path ("{parsed.path or "/"}") paired with campaign tracking query parameters on an unverified domain.',
                    hi=f'अनौपचारिक डोमेन पर इनाम/रीडायरेक्ट पथ ("{parsed.path or "/"}") के साथ लंबे ट्रैकिंग पैरामीटर जुड़े हैं।',
                ),
            )
        )
        notes.append(
            LocalizedText(
                en="Unverified prize/claim path with opaque tracking parameters.",
                hi="अपारदर्शी ट्रैकिंग पैरामीटर के साथ संदिग्ध इनाम पथ।",
            )
        )

    anatomy = UrlAnatomy(
        rawUrl=cleaned,
        scheme=scheme,
        subdomain=subdomain,
        registeredDomain=registered_domain,
        tld=tld,
        path=path_with_query,
        suspiciousParams=suspicious_params,
        isIpHost=is_ip,
        isPunycode=is_punycode,
        isShortener=is_shortener,
        isHttpOnly=is_http_only,
        hasApkExtension=has_apk,
        impersonatedBrand=impersonated_name,
        legitimateDomain=legitimate_domain,
        reputationStatus=check_passive_reputation(full_root_domain),
        notes=notes,
    )

    if not url_rules:
        return anatomy, url_rules, None

    rec_action = (
        LocalizedText(
            en=f"Do not open this link. Visit the official site ({legitimate_domain}) directly in your browser.",
            hi=f"यह लिंक न खोलें। सीधे आधिकारिक वेबसाइट ({legitimate_domain}) पर जाएं।",
        )
        if legitimate_domain
        else LocalizedText(
            en="Do not open unverified links received in unsolicited messages.",
            hi="अनजान संदेशों में आए किसी भी असत्यापित लिंक को न खोलें।",
        )
    )

    draft = UrlAnnotationDraft(
        raw_url=cleaned,
        category="malware_link" if has_apk else "fake_domain",
        category_label=(
            LocalizedText(en="Malicious APK Link", hi="खतरनाक APK लिंक")
            if has_apk
            else LocalizedText(en="Suspicious / Fake Domain", hi="नकली या संदिग्ध डोमेन")
        ),
        why_suspicious=url_rules[0].explanation,
        potential_impact=LocalizedText(
            en="Opening this link can lead to credential harvesting, fake payment checkout, or malware.",
            hi="इसे खोलने पर आप फर्जी लॉगिन पेज, भुगतान जाल या मैलवेयर के शिकार हो सकते हैं।",
        ),
        recommended_action=rec_action,
        severity="high" if any(r.severity == "high" for r in url_rules) else "medium",
    )

    return anatomy, url_rules, draft
