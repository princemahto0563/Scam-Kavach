from __future__ import annotations

from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
import json
import re
import threading
import time
from typing import Any
from urllib.parse import quote, urljoin, urlparse
import httpx
from app.core.security import (
    ALLOWED_REPUTATION_HOSTS,
    assert_safe_rdap_url,
    is_internal_hostname,
    is_restricted_ip,
    is_valid_public_domain_for_passive_lookup,
)
from app.core.url_analyzer import (
    KNOWN_BRANDS,
    OFFLINE_TLD_EXTRACT,
    OFFICIAL_SAFE_DOMAINS,
    TYPOSQUAT_TARGETS,
    _levenshtein,
)
from app.db.history_store import HistoryStorageError, HistoryStore
from app.schemas.scan import (
    DiffToken,
    DomainIntelResponse,
    DomainLookalikeResult,
    LocalizedText,
    LookalikeMutationType,
    RdapIntelResult,
)


# Verified authoritative RDAP base URLs (prioritizes NIXI for Indian ccTLDs)
STATIC_RDAP_SERVERS: dict[str, str] = {
    "in": "https://rdap.nixiregistry.in/rdap/",
    "co.in": "https://rdap.nixiregistry.in/rdap/",
    "gov.in": "https://rdap.nixiregistry.in/rdap/",
    "org.in": "https://rdap.nixiregistry.in/rdap/",
    "ac.in": "https://rdap.nixiregistry.in/rdap/",
    "net.in": "https://rdap.nixiregistry.in/rdap/",
    "com": "https://rdap.verisign.com/com/v1/",
    "net": "https://rdap.verisign.com/net/v1/",
    "org": "https://rdap.publicinterestregistry.org/rdap/",
    "xyz": "https://rdap.centralnic.com/xyz/",
    "icu": "https://rdap.centralnic.com/icu/",
    "shop": "https://rdap.centralnic.com/shop/",
    "club": "https://rdap.centralnic.com/club/",
    "top": "https://rdap.zdnsgtld.com/top/",
    "sbi": "https://rdap.identitydigital.services/rdap/",
    "info": "https://rdap.identitydigital.services/rdap/",
}

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
FALLBACK_RDAP_BASE = "https://rdap.org/"

RDAP_SUCCESS_TTL_SECONDS = 86400  # 24 hours
RDAP_UNAVAILABLE_TTL_SECONDS = 3600  # 1 hour
RDAP_TRANSIENT_TTL_SECONDS = 300  # 5 minutes for rate_limited / timeout
BOOTSTRAP_TTL_SECONDS = 7 * 86400  # 7 days

# Unicode homograph / confusable table covering Cyrillic, Greek, and Latin extensions
UNICODE_CONFUSABLES: dict[str, tuple[str, str]] = {
    "\u0430": ("a", "Cyrillic 'а'"),
    "\u0435": ("e", "Cyrillic 'е'"),
    "\u0456": ("i", "Cyrillic 'і'"),
    "\u043e": ("o", "Cyrillic 'о'"),
    "\u0440": ("p", "Cyrillic 'р'"),
    "\u0441": ("c", "Cyrillic 'с'"),
    "\u0445": ("x", "Cyrillic 'х'"),
    "\u0443": ("y", "Cyrillic 'у'"),
    "\u043a": ("k", "Cyrillic 'к'"),
    "\u0455": ("s", "Cyrillic 'ѕ'"),
    "\u0458": ("j", "Cyrillic 'ј'"),
    "\u04bb": ("h", "Cyrillic 'һ'"),
    "\u0501": ("d", "Cyrillic 'ԁ'"),
    "\u03b1": ("a", "Greek 'α'"),
    "\u03b5": ("e", "Greek 'ε'"),
    "\u03b9": ("i", "Greek 'ι'"),
    "\u03bf": ("o", "Greek 'ο'"),
    "\u03c1": ("p", "Greek 'ρ'"),
    "\u03ba": ("k", "Greek 'κ'"),
    "\u0251": ("a", "Latin alpha 'ɑ'"),
    "\u0261": ("g", "Latin script 'ɡ'"),
    "\u0131": ("i", "Turkish dotless 'ı'"),
}

ADDITIONAL_OFFICIAL_TARGETS: tuple[tuple[str, str], ...] = (
    ("Apple", "apple.com"),
    ("Income Tax India", "incometax.gov.in"),
    ("Reserve Bank of India (RBI)", "rbi.org.in"),
)

# Bounded sliding-window rate limiter with LRU eviction and expired-bucket pruning
class RdapRateLimiter:
    def __init__(
        self,
        max_requests: int = 20,
        window_seconds: int = 60,
        max_keys: int = 2048,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max(1, max_keys)
        self._lock = threading.RLock()
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()

    def _prune_expired_locked(self, cutoff: float) -> None:
        expired_keys: list[str] = []
        for k, bucket in self._hits.items():
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if not bucket:
                expired_keys.append(k)
        for k in expired_keys:
            del self._hits[k]

    @property
    def tracked_key_count(self) -> int:
        with self._lock:
            self._prune_expired_locked(time.monotonic() - self.window_seconds)
            return len(self._hits)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            existing = self._hits.get(key)
            if existing is not None:
                while existing and existing[0] < cutoff:
                    existing.popleft()
                if not existing:
                    del self._hits[key]
                    existing = None

            if existing is None:
                if len(self._hits) >= self.max_keys:
                    self._prune_expired_locked(cutoff)
                while len(self._hits) >= self.max_keys:
                    self._hits.popitem(last=False)
                self._hits[key] = deque([now])
                return True

            if len(existing) >= self.max_requests:
                self._hits.move_to_end(key)
                return False

            existing.append(now)
            self._hits.move_to_end(key)
            return True


rdap_rate_limiter = RdapRateLimiter(max_requests=20, window_seconds=60)


class DomainValidationError(ValueError):
    """Raised when domainOrUrl cannot safely yield a valid public registrable domain."""


def extract_registrable_domain(raw_input: str) -> tuple[str, str, str]:
    """
    Safely extract (ascii_root_domain, unicode_or_display_host, tld_suffix) from a domain or URL.
    Never makes network requests. Rejects empty, internal, IP, and malformed inputs.
    """
    cleaned = raw_input.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise DomainValidationError("Domain or URL cannot contain spaces or be empty.")

    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned))
    if has_scheme and not re.match(r"^https?://", cleaned, re.IGNORECASE):
        raise DomainValidationError("Only http:// or https:// URLs or plain domains are supported.")

    normalized_url = cleaned if has_scheme else f"https://{cleaned}"
    try:
        parsed = urlparse(normalized_url)
    except ValueError as exc:
        raise DomainValidationError("Malformed URL or domain syntax.") from exc

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname or len(hostname) > 253:
        raise DomainValidationError("Invalid domain hostname length.")

    if is_restricted_ip(hostname) or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        raise DomainValidationError("Raw IP addresses do not have RDAP domain registration records.")

    if is_internal_hostname(hostname):
        raise DomainValidationError("Internal or private hostnames are restricted.")

    if not is_valid_public_domain_for_passive_lookup(hostname):
        raise DomainValidationError("Input is not a valid public domain name.")

    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainValidationError("Invalid internationalized domain encoding.") from exc

    ext = OFFLINE_TLD_EXTRACT(ascii_host)
    if not ext.domain or not ext.suffix:
        raise DomainValidationError("Unable to identify a valid registered domain and public suffix.")

    ascii_root = f"{ext.domain}.{ext.suffix}".lower()
    if not is_valid_public_domain_for_passive_lookup(ascii_root):
        raise DomainValidationError("Extracted registrable domain failed validation.")

    return ascii_root, hostname, ext.suffix.lower()


def _decode_idna_safe(ascii_domain: str) -> str:
    try:
        return ascii_domain.encode("ascii").decode("idna")
    except UnicodeError:
        return ascii_domain


def _to_confusable_skeleton(text: str) -> str:
    out: list[str] = []
    for ch in text.lower():
        if ch in UNICODE_CONFUSABLES:
            out.append(UNICODE_CONFUSABLES[ch][0])
        else:
            out.append(ch)
    joined = "".join(out)
    return (
        joined.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _all_brand_targets() -> list[tuple[str, str]]:
    targets: list[tuple[str, str]] = []
    seen: set[str] = set()
    for b in KNOWN_BRANDS:
        for dom in b.official_domains:
            if dom not in seen:
                seen.add(dom)
                targets.append((b.brand_name, dom))
    for _, brand_name, dom in TYPOSQUAT_TARGETS:
        if dom not in seen:
            seen.add(dom)
            targets.append((brand_name, dom))
    for brand_name, dom in ADDITIONAL_OFFICIAL_TARGETS:
        if dom not in seen:
            seen.add(dom)
            targets.append((brand_name, dom))
    return targets


def _merge_transposition_opcodes(
    opcodes: list[tuple[str, int, int, int, int]],
    off_part: str,
    susp_part: str,
) -> list[tuple[str, int, int, int, int]]:
    """Collapse SequenceMatcher (insert/equal/delete) triples of single transposed chars into 'reorder'."""
    merged: list[tuple[str, int, int, int, int]] = []
    idx = 0
    while idx < len(opcodes):
        if idx + 2 < len(opcodes):
            t1, o1a, o1b, s1a, s1b = opcodes[idx]
            t2, o2a, o2b, s2a, s2b = opcodes[idx + 1]
            t3, o3a, o3b, s3a, s3b = opcodes[idx + 2]
            if (
                t2 == "equal"
                and (o2b - o2a) == 1
                and (
                    (t1 == "insert" and t3 == "delete" and susp_part[s1a:s1b].lower() == off_part[o3a:o3b].lower() and (s1b - s1a) == 1)
                    or (t1 == "delete" and t3 == "insert" and off_part[o1a:o1b].lower() == susp_part[s3a:s3b].lower() and (o1b - o1a) == 1)
                )
            ):
                merged.append(("reorder", o1a, o3b, s1a, s3b))
                idx += 3
                continue
        merged.append(opcodes[idx])
        idx += 1
    return merged


def _align_segment_tokens(
    off_part: str,
    susp_part: str,
    mutations: set[LookalikeMutationType],
    track_label_mutations: bool,
) -> tuple[list[DiffToken], list[DiffToken]]:
    susp_tokens: list[DiffToken] = []
    off_tokens: list[DiffToken] = []

    raw_opcodes = SequenceMatcher(None, off_part.lower(), susp_part.lower(), autojunk=False).get_opcodes()
    opcodes = _merge_transposition_opcodes(raw_opcodes, off_part, susp_part)
    for tag, i1, i2, j1, j2 in opcodes:
        off_seg = off_part[i1:i2]
        susp_seg = susp_part[j1:j2]

        if tag == "equal":
            off_tokens.append(DiffToken(text=off_seg, op="equal"))
            susp_tokens.append(DiffToken(text=susp_seg, op="equal"))
        elif tag == "reorder":
            off_tokens.append(DiffToken(text=off_seg, op="reordered"))
            susp_tokens.append(DiffToken(text=susp_seg, op="reordered"))
            if track_label_mutations:
                mutations.add("reordered_characters")
        elif tag == "insert":
            susp_tokens.append(DiffToken(text=susp_seg, op="inserted"))
            if track_label_mutations:
                if "-" in susp_seg:
                    mutations.add("hyphen_insertion")
                if any(ch.isalnum() for ch in susp_seg):
                    mutations.add("extra_character")
        elif tag == "delete":
            off_tokens.append(DiffToken(text=off_seg, op="missing"))
            if track_label_mutations and any(ch.isalnum() for ch in off_seg):
                mutations.add("missing_character")
        elif tag == "replace":
            is_reordered = (
                len(off_seg) >= 2
                and len(off_seg) == len(susp_seg)
                and sorted(off_seg.lower()) == sorted(susp_seg.lower())
                and off_seg.lower() != susp_seg.lower()
            )
            if is_reordered:
                off_tokens.append(DiffToken(text=off_seg, op="reordered"))
                susp_tokens.append(DiffToken(text=susp_seg, op="reordered"))
                if track_label_mutations:
                    mutations.add("reordered_characters")
                continue

            has_homograph_in_seg = any(ch in UNICODE_CONFUSABLES or ord(ch) > 127 for ch in susp_seg)
            if has_homograph_in_seg:
                for ch in susp_seg:
                    if ch in UNICODE_CONFUSABLES or ord(ch) > 127:
                        susp_tokens.append(DiffToken(text=ch, op="homograph"))
                    else:
                        susp_tokens.append(DiffToken(text=ch, op="substituted"))
                off_tokens.append(DiffToken(text=off_seg, op="substituted"))
                mutations.add("unicode_homograph")
            else:
                off_tokens.append(DiffToken(text=off_seg, op="substituted"))
                susp_tokens.append(DiffToken(text=susp_seg, op="substituted"))
                if track_label_mutations:
                    mutations.add("character_substitution")

    return susp_tokens, off_tokens


def _build_char_diff_tokens(
    suspicious_display: str,
    official_domain: str,
) -> tuple[list[DiffToken], list[DiffToken], list[LookalikeMutationType]]:
    mutations: set[LookalikeMutationType] = set()
    susp_ext = OFFLINE_TLD_EXTRACT(suspicious_display)
    off_ext = OFFLINE_TLD_EXTRACT(official_domain)

    susp_label = susp_ext.domain or suspicious_display
    off_label = off_ext.domain or official_domain
    susp_suffix = susp_ext.suffix.lower()
    off_suffix = off_ext.suffix.lower()

    susp_tokens, off_tokens = _align_segment_tokens(
        off_label, susp_label, mutations, track_label_mutations=True
    )

    if susp_suffix or off_suffix:
        dot = DiffToken(text=".", op="equal")
        susp_tokens.append(dot)
        off_tokens.append(dot)

        if off_suffix == susp_suffix:
            eq = DiffToken(text=off_suffix, op="equal")
            susp_tokens.append(eq)
            off_tokens.append(eq)
        else:
            mutations.add("tld_difference")
            s_suf, o_suf = _align_segment_tokens(
                off_suffix, susp_suffix, mutations, track_label_mutations=False
            )
            susp_tokens.extend(s_suf)
            off_tokens.extend(o_suf)

    return susp_tokens, off_tokens, sorted(mutations)


def analyze_domain_lookalike(ascii_root: str, raw_hostname: str) -> DomainLookalikeResult:
    """Compare a domain against official Indian brands and compute character-level visual diffs."""
    unicode_root = _decode_idna_safe(ascii_root)
    has_punycode = "xn--" in ascii_root or "xn--" in raw_hostname.lower()

    homograph_details: list[LocalizedText] = []
    seen_homographs: set[str] = set()
    for ch in unicode_root:
        if ord(ch) > 127 and ch not in seen_homographs:
            seen_homographs.add(ch)
            codepoint = f"U+{ord(ch):04X}"
            if ch in UNICODE_CONFUSABLES:
                ascii_equiv, label = UNICODE_CONFUSABLES[ch]
                homograph_details.append(
                    LocalizedText(
                        en=f"{label} ({codepoint}) visually mimics Latin '{ascii_equiv}'.",
                        hi=f"{label} ({codepoint}) देखने में अंग्रेज़ी अक्षर '{ascii_equiv}' जैसा दिखता है।",
                    )
                )
            else:
                homograph_details.append(
                    LocalizedText(
                        en=f"Contains non-ASCII Unicode character '{ch}' ({codepoint}).",
                        hi=f"इसमें गैर-ASCII यूनिकोड अक्षर '{ch}' ({codepoint}) शामिल है।",
                    )
                )

    has_unicode_homograph = len(homograph_details) > 0

    if ascii_root in OFFICIAL_SAFE_DOMAINS:
        return DomainLookalikeResult(
            isOfficialVerified=True,
            isLookalike=False,
            suspiciousDomain=ascii_root,
            officialDomain=ascii_root,
            matchedBrand=None,
            punycodeDecoded=unicode_root if has_punycode else None,
            hasPunycode=has_punycode,
            hasUnicodeHomograph=has_unicode_homograph,
            homographDetails=homograph_details,
            mutationTypes=[],
            suspiciousTokens=[DiffToken(text=ascii_root, op="equal")],
            officialTokens=[DiffToken(text=ascii_root, op="equal")],
            similarityScore=1.0,
            explanation=LocalizedText(
                en=f"'{ascii_root}' matches an official reference domain monitored by SCAM KAVACH.",
                hi=f"'{ascii_root}' SCAM KAVACH की आधिकारिक संदर्भ सूची में सत्यापित डोमेन से मेल खाता है।",
            ),
        )

    susp_ext = OFFLINE_TLD_EXTRACT(ascii_root)
    susp_label = susp_ext.domain.lower()
    unicode_ext = OFFLINE_TLD_EXTRACT(unicode_root)
    unicode_label = unicode_ext.domain.lower()
    skel_label = _to_confusable_skeleton(unicode_label)
    skel_compact = skel_label.replace("-", "")

    best_match: tuple[float, str, str] | None = None

    for brand_name, official_dom in _all_brand_targets():
        off_label = OFFLINE_TLD_EXTRACT(official_dom).domain.lower()
        sim_full = SequenceMatcher(None, official_dom.lower(), _to_confusable_skeleton(unicode_root)).ratio()
        sim_label = SequenceMatcher(None, off_label, skel_label).ratio()
        edit_dist = _levenshtein(skel_compact, off_label)

        brand_kw_hit = any(
            kw in skel_label or kw in susp_label
            for b in KNOWN_BRANDS
            if official_dom in b.official_domains
            for kw in (b.keyword,)
        )

        # Match if edit distance close (<=2), brand keyword impersonated, or strong skeleton similarity
        is_candidate = brand_kw_hit or (0 <= edit_dist <= 2) or (sim_label >= 0.72)
        if not is_candidate:
            continue

        rank_score = sim_label * 0.65 + sim_full * 0.35 + (0.25 if brand_kw_hit else 0.0)
        if edit_dist <= 2:
            rank_score += 0.25 - (edit_dist * 0.05)

        if best_match is None or rank_score > best_match[0]:
            best_match = (rank_score, brand_name, official_dom)

    if best_match is None:
        mutations: list[LookalikeMutationType] = []
        if has_punycode:
            mutations.append("punycode_idn")
        if has_unicode_homograph:
            mutations.append("unicode_homograph")

        return DomainLookalikeResult(
            isOfficialVerified=False,
            isLookalike=False,
            suspiciousDomain=unicode_root if has_punycode else ascii_root,
            officialDomain=None,
            matchedBrand=None,
            punycodeDecoded=unicode_root if has_punycode else None,
            hasPunycode=has_punycode,
            hasUnicodeHomograph=has_unicode_homograph,
            homographDetails=homograph_details,
            mutationTypes=mutations,
            suspiciousTokens=[DiffToken(text=unicode_root if has_punycode else ascii_root, op="homograph" if has_unicode_homograph else "equal")],
            officialTokens=[],
            similarityScore=0.0,
            explanation=LocalizedText(
                en=(
                    f"Punycode/Unicode encoding detected ('{ascii_root}' decodes to '{unicode_root}'). Inspect letters closely for look-alike tricks."
                    if has_punycode or has_unicode_homograph
                    else f"'{ascii_root}' did not match a monitored bank or government brand look-alike, though absence of a match does not make an unfamiliar site safe."
                ),
                hi=(
                    f"प्यूनीकोड/यूनिकोड एन्कोडिंग मिली ('{ascii_root}' का रूप '{unicode_root}' है)। मिलते-जुलते नकली अक्षरों की सावधानी से जांच करें।"
                    if has_punycode or has_unicode_homograph
                    else f"'{ascii_root}' निगरानी सूची के किसी प्रमुख बैंक या सरकारी ब्रांड की नकल जैसा नहीं दिखा, पर इससे कोई अनजान साइट सुरक्षित साबित नहीं होती।"
                ),
            ),
        )

    _, matched_brand, official_domain = best_match
    susp_display = unicode_root if has_punycode else ascii_root
    susp_tokens, off_tokens, diff_mutations = _build_char_diff_tokens(susp_display, official_domain)

    all_mutations: list[LookalikeMutationType] = list(diff_mutations)
    if "brand_impersonation" not in all_mutations:
        all_mutations.append("brand_impersonation")
    if has_punycode and "punycode_idn" not in all_mutations:
        all_mutations.append("punycode_idn")
    if has_unicode_homograph and "unicode_homograph" not in all_mutations:
        all_mutations.append("unicode_homograph")

    sim_ratio = round(
        SequenceMatcher(None, official_domain.lower(), _to_confusable_skeleton(unicode_root)).ratio(),
        3,
    )

    reasons_en: list[str] = []
    reasons_hi: list[str] = []
    if "hyphen_insertion" in all_mutations or "extra_character" in all_mutations:
        reasons_en.append("adds extra hyphens/words")
        reasons_hi.append("अतिरिक्त शब्द या हाइफ़न (-) जोड़े गए हैं")
    if "character_substitution" in all_mutations:
        reasons_en.append("substitutes look-alike characters")
        reasons_hi.append("मिलते-जुलते अक्षर या अंक बदले गए हैं")
    if "missing_character" in all_mutations:
        reasons_en.append("drops expected letters")
        reasons_hi.append("असली नाम के कुछ अक्षर हटाए गए हैं")
    if "reordered_characters" in all_mutations:
        reasons_en.append("swaps adjacent letters")
        reasons_hi.append("आस-पास के अक्षरों का क्रम बदला गया है")
    if "unicode_homograph" in all_mutations or "punycode_idn" in all_mutations:
        reasons_en.append("uses Punycode/Unicode homograph characters")
        reasons_hi.append("प्यूनीकोड/यूनिकोड नकली अक्षर उपयोग किए गए हैं")
    if "tld_difference" in all_mutations:
        reasons_en.append("uses a different domain ending")
        reasons_hi.append("अलग डोमेन एक्सटेंशन (.xyz/.in आदि) का उपयोग किया गया है")

    summary_en = ", ".join(reasons_en) if reasons_en else "closely mimics an official domain name"
    summary_hi = ", ".join(reasons_hi) if reasons_hi else "असली डोमेन नाम से काफी मिलता-जुलता दिखता है"

    return DomainLookalikeResult(
        isOfficialVerified=False,
        isLookalike=True,
        suspiciousDomain=susp_display,
        officialDomain=official_domain,
        matchedBrand=matched_brand,
        punycodeDecoded=unicode_root if has_punycode else None,
        hasPunycode=has_punycode,
        hasUnicodeHomograph=has_unicode_homograph,
        homographDetails=homograph_details,
        mutationTypes=all_mutations,
        suspiciousTokens=susp_tokens,
        officialTokens=off_tokens,
        similarityScore=sim_ratio,
        explanation=LocalizedText(
            en=(
                f"'{susp_display}' resembles official {matched_brand} domain '{official_domain}': it {summary_en}. "
                "Similarity is a warning signal and does not by itself prove fraud or official affiliation."
            ),
            hi=(
                f"'{susp_display}' आधिकारिक {matched_brand} डोमेन '{official_domain}' से मिलता-जुलता है: इसमें {summary_hi}। "
                "समानता केवल एक जोखिम संकेत है—यह अपने-आप आधिकारिक जुड़ाव या अपराध साबित नहीं करती।"
            ),
        ),
    )


def _parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_registrar_name(rdap_json: dict[str, Any]) -> str | None:
    entities = rdap_json.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in entity.get("roles", [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                    val = str(prop[3]).strip()
                    if val:
                        return val
        handle = str(entity.get("handle", "")).strip()
        if handle:
            return handle
    return None


def _parse_rdap_payload(
    rdap_json: dict[str, Any],
    registry_source: str,
    now_dt: datetime,
) -> RdapIntelResult:
    now_iso = now_dt.isoformat().replace("+00:00", "Z")
    events = rdap_json.get("events")
    reg_dt: datetime | None = None
    reg_iso: str | None = None
    changed_iso: str | None = None
    expires_iso: str | None = None

    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction", "")).strip().lower()
            date_str = str(ev.get("eventDate", "")).strip()
            parsed_dt = _parse_iso_datetime(date_str)
            if not parsed_dt:
                continue
            iso_val = parsed_dt.isoformat().replace("+00:00", "Z")
            if action == "registration" and reg_dt is None:
                reg_dt = parsed_dt
                reg_iso = iso_val
            elif action == "last changed" and changed_iso is None:
                changed_iso = iso_val
            elif action == "expiration" and expires_iso is None:
                expires_iso = iso_val

    registrar = _extract_registrar_name(rdap_json)

    if reg_dt is None or reg_iso is None:
        return RdapIntelResult(
            status="missing_registration_date",
            lastChangedAt=changed_iso,
            expiresAt=expires_iso,
            registrar=registrar,
            registrySource=registry_source,
            cached=False,
            lastCheckedAt=now_iso,
            note=LocalizedText(
                en="RDAP record found, but the registry omitted or redacted the domain registration date. Domain age unavailable—do not assume safety.",
                hi="RDAP रिकॉर्ड मिला, लेकिन रजिस्ट्री ने पंजीकरण तिथि साझा नहीं की। डोमेन आयु उपलब्ध नहीं है—इसे सुरक्षित न मानें।",
            ),
        )

    age_days = max(0, (now_dt - reg_dt).days)
    is_new = age_days <= 30

    if is_new:
        note = LocalizedText(
            en=f"Registered {age_days} day(s) ago (under 30 days). Newly registered domains are higher risk for short-lived phishing campaigns, though age alone does not prove fraud.",
            hi=f"यह डोमेन {age_days} दिन पहले पंजीकृत हुआ (30 दिनों से कम)। नए डोमेन अस्थायी फ़िशिंग के लिए अधिक उपयोग होते हैं, हालांकि केवल नया होना धोखाधड़ी साबित नहीं करता।",
        )
    else:
        note = LocalizedText(
            en=f"Registered {age_days} days ago (first seen {reg_iso[:10]}). Older registration age alone never proves a site is safe or trustworthy.",
            hi=f"यह डोमेन {age_days} दिन पहले ({reg_iso[:10]}) पंजीकृत हुआ। केवल पुराना डोमेन होना किसी वेबसाइट के सुरक्षित होने का प्रमाण नहीं है।",
        )

    return RdapIntelResult(
        status="available",
        createdAt=reg_iso,
        lastChangedAt=changed_iso,
        expiresAt=expires_iso,
        ageDays=age_days,
        isNewlyRegistered=is_new,
        registrar=registrar,
        registrySource=registry_source,
        cached=False,
        lastCheckedAt=now_iso,
        note=note,
    )


async def _fetch_json_with_safe_redirects(
    client: httpx.AsyncClient,
    start_url: str,
    require_allowlist_first_hop: bool = True,
    resolve_dns: bool = True,
) -> tuple[httpx.Response, str]:
    """
    Execute an HTTPS GET with manual redirect inspection (max 3 hops).
    Every target and redirect host must use HTTPS and resolve strictly to public IPs.
    """
    current_url = assert_safe_rdap_url(
        start_url,
        allowed_hosts=ALLOWED_REPUTATION_HOSTS,
        require_allowlist=require_allowlist_first_hop,
        resolve_dns=resolve_dns,
    )

    for _ in range(4):
        resp = await client.get(current_url, headers={"Accept": "application/rdap+json, application/json"})
        if resp.is_redirect:
            loc = resp.headers.get("location")
            if not loc:
                return resp, urlparse(current_url).hostname or "rdap"
            next_url = urljoin(current_url, loc)
            # IANA bootstrap redirects point to authoritative TLD RDAP servers; still enforce HTTPS + non-internal
            current_url = assert_safe_rdap_url(
                next_url, require_allowlist=False, resolve_dns=resolve_dns
            )
            continue
        return resp, urlparse(current_url).hostname or "rdap"

    raise ValueError("Exceeded maximum safe RDAP redirect hops.")


async def _resolve_rdap_base_for_domain(
    suffix: str,
    store: HistoryStore,
    client: httpx.AsyncClient,
    now_dt: datetime,
    resolve_dns: bool = True,
) -> tuple[str, bool]:
    """
    Return (rdap_base_url, is_statically_allowlisted).
    Checks curated registry servers first (including NIXI for .in), then IANA bootstrap cache, else rdap.org.
    """
    lowered = suffix.lower().strip(".")
    if lowered in STATIC_RDAP_SERVERS:
        return STATIC_RDAP_SERVERS[lowered], True

    root_tld = lowered.split(".")[-1]
    if root_tld in STATIC_RDAP_SERVERS:
        return STATIC_RDAP_SERVERS[root_tld], True

    now_iso = now_dt.isoformat().replace("+00:00", "Z")
    try:
        cached_bootstrap = store.get_bootstrap_cache("iana_dns", now_iso)
    except HistoryStorageError:
        cached_bootstrap = None
    bootstrap_map: dict[str, str] | None = None

    if cached_bootstrap:
        try:
            bootstrap_map = json.loads(cached_bootstrap)
        except json.JSONDecodeError:
            bootstrap_map = None

    if bootstrap_map is None:
        try:
            resp, _ = await _fetch_json_with_safe_redirects(
                client,
                IANA_BOOTSTRAP_URL,
                require_allowlist_first_hop=True,
                resolve_dns=resolve_dns,
            )
            if resp.status_code == 200:
                payload = resp.json()
                parsed_map: dict[str, str] = {}
                for entry in payload.get("services", []):
                    if isinstance(entry, list) and len(entry) == 2:
                        tlds, urls = entry
                        https_urls = [str(u) for u in urls if str(u).startswith("https://")]
                        if https_urls:
                            chosen = https_urls[0] if https_urls[0].endswith("/") else f"{https_urls[0]}/"
                            for t in tlds:
                                parsed_map[str(t).lower()] = chosen
                if parsed_map:
                    bootstrap_map = parsed_map
                    exp = (now_dt + timedelta(seconds=BOOTSTRAP_TTL_SECONDS)).isoformat().replace("+00:00", "Z")
                    try:
                        store.set_bootstrap_cache("iana_dns", json.dumps(parsed_map), now_iso, exp)
                    except HistoryStorageError:
                        pass
        except Exception:
            bootstrap_map = None

    if bootstrap_map and root_tld in bootstrap_map:
        candidate = bootstrap_map[root_tld]
        host = (urlparse(candidate).hostname or "").lower()
        return candidate, host in ALLOWED_REPUTATION_HOSTS

    return FALLBACK_RDAP_BASE, True


async def lookup_rdap_domain(
    ascii_root: str,
    suffix: str,
    store: HistoryStore,
    client_key: str = "local",
    http_client: httpx.AsyncClient | None = None,
) -> RdapIntelResult:
    """
    Opt-in RDAP domain registration lookup with SQLite TTL caching and rate limiting.
    Never opens or fetches user-supplied websites directly.
    """
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat().replace("+00:00", "Z")

    try:
        cached_hit = store.get_rdap_cache(ascii_root, now_iso)
    except HistoryStorageError:
        cached_hit = None
    if cached_hit is not None:
        raw_payload, fetched_at = cached_hit
        try:
            parsed = RdapIntelResult.model_validate_json(raw_payload)
            return parsed.model_copy(update={"cached": True, "lastCheckedAt": fetched_at})
        except Exception:
            pass

    if not rdap_rate_limiter.allow(client_key):
        return RdapIntelResult(
            status="rate_limited",
            cached=False,
            lastCheckedAt=now_iso,
            note=LocalizedText(
                en="RDAP lookup rate limit reached temporarily. Domain age unavailable—do not treat this domain as safe.",
                hi="RDAP जांच की सीमा अस्थायी रूप से पूरी हो गई है। डोमेन आयु उपलब्ध नहीं है—इसे सुरक्षित न समझें।",
            ),
        )

    owns_client = http_client is None
    resolve_dns = owns_client
    client = http_client or httpx.AsyncClient(
        timeout=httpx.Timeout(connect=3.0, read=5.0, write=3.0, pool=3.0),
        follow_redirects=False,
        trust_env=False,
    )

    try:
        base_url, is_allowlisted = await _resolve_rdap_base_for_domain(
            suffix, store, client, now_dt, resolve_dns=resolve_dns
        )
        query_url = f"{base_url.rstrip('/')}/domain/{quote(ascii_root, safe='')}"
        resp, registry_host = await _fetch_json_with_safe_redirects(
            client,
            query_url,
            require_allowlist_first_hop=is_allowlisted,
            resolve_dns=resolve_dns,
        )

        # Fallback to rdap.org if direct registry returned 404/429 cleanly? No, 429 must respect backoff!
        if resp.status_code == 429:
            result = RdapIntelResult(
                status="rate_limited",
                registrySource=registry_host,
                cached=False,
                lastCheckedAt=now_iso,
                note=LocalizedText(
                    en="RDAP registry temporarily rate-limited this request. Domain age unavailable—never assume the site is safe.",
                    hi="RDAP सर्वर ने अस्थायी रूप से अनुरोध सीमित किया है। डोमेन आयु उपलब्ध नहीं है—इसे सुरक्षित न समझें।",
                ),
            )
            ttl = RDAP_TRANSIENT_TTL_SECONDS
        elif resp.status_code == 200:
            rdap_json = resp.json()
            if not isinstance(rdap_json, dict):
                raise ValueError("Unexpected RDAP JSON structure.")
            result = _parse_rdap_payload(rdap_json, registry_host, now_dt)
            ttl = RDAP_SUCCESS_TTL_SECONDS if result.status == "available" else RDAP_UNAVAILABLE_TTL_SECONDS
        else:
            result = RdapIntelResult(
                status="unavailable",
                registrySource=registry_host,
                cached=False,
                lastCheckedAt=now_iso,
                note=LocalizedText(
                    en=f"RDAP registration record unavailable (status {resp.status_code}). Unavailable data does not indicate safety.",
                    hi=f"RDAP पंजीकरण विवरण उपलब्ध नहीं है (स्थिति {resp.status_code})। जानकारी न मिलने का अर्थ सुरक्षित होना नहीं है।",
                ),
            )
            ttl = RDAP_UNAVAILABLE_TTL_SECONDS

        expires_iso = (now_dt + timedelta(seconds=ttl)).isoformat().replace("+00:00", "Z")
        try:
            store.set_rdap_cache(ascii_root, result.status, result.model_dump_json(), now_iso, expires_iso)
        except HistoryStorageError:
            pass
        return result

    except httpx.TimeoutException:
        result = RdapIntelResult(
            status="timeout",
            cached=False,
            lastCheckedAt=now_iso,
            note=LocalizedText(
                en="RDAP registry request timed out. Domain age unavailable—do not treat as safe.",
                hi="RDAP सर्वर से समय सीमा में उत्तर नहीं मिला। डोमेन आयु उपलब्ध नहीं है—इसे सुरक्षित न समझें।",
            ),
        )
        expires_iso = (now_dt + timedelta(seconds=RDAP_TRANSIENT_TTL_SECONDS)).isoformat().replace("+00:00", "Z")
        try:
            store.set_rdap_cache(ascii_root, result.status, result.model_dump_json(), now_iso, expires_iso)
        except HistoryStorageError:
            pass
        return result

    except Exception:
        result = RdapIntelResult(
            status="unavailable",
            cached=False,
            lastCheckedAt=now_iso,
            note=LocalizedText(
                en="Domain age unavailable: RDAP server could not be reached cleanly. Never interpret unavailable data as safe.",
                hi="डोमेन आयु उपलब्ध नहीं है: RDAP सर्वर से जानकारी नहीं मिल सकी। इसे कभी सुरक्षित न समझें।",
            ),
        )
        expires_iso = (now_dt + timedelta(seconds=RDAP_UNAVAILABLE_TTL_SECONDS)).isoformat().replace("+00:00", "Z")
        try:
            store.set_rdap_cache(ascii_root, result.status, result.model_dump_json(), now_iso, expires_iso)
        except HistoryStorageError:
            pass
        return result

    finally:
        if owns_client:
            await client.aclose()


async def run_domain_intelligence(
    raw_input: str,
    store: HistoryStore,
    client_key: str = "local",
    http_client: httpx.AsyncClient | None = None,
) -> DomainIntelResponse:
    """Validate input domain, compute offline look-alike character diff, and query cached RDAP intelligence."""
    ascii_root, raw_hostname, suffix = extract_registrable_domain(raw_input)
    lookalike = analyze_domain_lookalike(ascii_root, raw_hostname)
    rdap = await lookup_rdap_domain(
        ascii_root=ascii_root,
        suffix=suffix,
        store=store,
        client_key=client_key,
        http_client=http_client,
    )

    return DomainIntelResponse(
        normalizedDomain=lookalike.suspiciousDomain,
        asciiDomain=ascii_root,
        rdap=rdap,
        lookalike=lookalike,
        disclaimer=LocalizedText(
            en="Domain registration age and visual similarity are advisory risk indicators only—neither alone proves fraud, and unavailable RDAP data never proves a domain is safe.",
            hi="डोमेन की आयु और नाम की समानता केवल जोखिम संकेत हैं—अकेले इनसे धोखाधड़ी साबित नहीं होती, और RDAP जानकारी न मिलने का अर्थ वेबसाइट का सुरक्षित होना नहीं है।",
        ),
    )
