import ipaddress
import re
import unicodedata
from urllib.parse import urlparse
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
import tldextract


OFFLINE_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

RISKY_TLDS = frozenset({
    "xyz", "top", "icu", "pw", "buzz", "click", "tk", "ml", "ga", "cf", "gq",
    "work", "loan", "shop", "club", "ru", "rest",
})

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "ow.ly",
    "shorturl.at", "goo.gl",
})


def canonicalize_url_for_ml(raw_url: str) -> str:
    """
    Canonicalize a URL for ML feature extraction by stripping the transport scheme
    (http/https) and leading 'www.' prefix so the classifier cannot exploit dataset
    scheme shortcuts (e.g., PhiUSIIL's 100% 'https://www.' legitimate class bias).
    """
    cleaned = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"https://{cleaned}"
    try:
        parsed = urlparse(cleaned)
        host = (parsed.netloc or "").lower()
        if host.startswith("www."):
            host = host[4:]
        path = parsed.path or ""
        if path == "/":
            path = ""
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{host}{path}{query}" or raw_url.strip().lower()
    except ValueError:
        return raw_url.strip().lower()


def extract_url_lexical_row(raw_url: str) -> list[float]:
    canon = canonicalize_url_for_ml(raw_url)
    parsed = urlparse(f"https://{canon}")
    hostname = (parsed.hostname or "").lower()

    is_ip = 0.0
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip = 1.0
    except ValueError:
        pass

    ext = OFFLINE_EXTRACT(hostname) if hostname and not is_ip else None
    subdomain = ext.subdomain if ext else ""
    tld = ext.suffix.lower() if ext else ""
    full_root = f"{ext.domain}.{tld}" if ext and ext.domain and tld else hostname

    url_len = float(len(canon))
    host_len = float(len(hostname))
    path_len = float(len(parsed.path or ""))
    dot_count = float(hostname.count("."))
    hyphen_count = float(hostname.count("-"))
    digits = sum(1 for ch in canon if ch.isdigit())
    digit_ratio = float(digits / max(1, len(canon)))
    special_count = float(sum(canon.count(ch) for ch in ("@", "?", "=", "&", "%", "_")))
    subdomain_depth = float(len([p for p in subdomain.split(".") if p])) if subdomain else 0.0
    has_punycode = 1.0 if "xn--" in hostname else 0.0
    is_risky_tld = 1.0 if tld in RISKY_TLDS else 0.0
    is_shortener = 1.0 if (hostname in URL_SHORTENERS or full_root in URL_SHORTENERS) else 0.0

    return [
        url_len,
        host_len,
        path_len,
        dot_count,
        hyphen_count,
        digit_ratio,
        special_count,
        subdomain_depth,
        is_ip,
        has_punycode,
        is_risky_tld,
        is_shortener,
    ]


class UrlLexicalExtractor(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer computing deterministic lexical statistics from URLs."""

    FEATURE_NAMES = [
        "url_length",
        "host_length",
        "path_length",
        "dot_count",
        "hyphen_count",
        "digit_ratio",
        "special_char_count",
        "subdomain_depth",
        "has_ip_host",
        "has_punycode",
        "is_risky_tld",
        "is_shortener",
    ]

    def fit(self, X, y=None):  # noqa: N803, ARG002
        return self

    def transform(self, X):  # noqa: N803
        return np.array([extract_url_lexical_row(str(u)) for u in X], dtype=np.float64)

    def get_feature_names_out(self, input_features=None):  # noqa: ARG002
        return np.asarray(self.FEATURE_NAMES, dtype=object)


class UrlCanonicalizer(BaseEstimator, TransformerMixin):
    """Transforms raw URL strings into scheme/www-stripped canonical strings for TF-IDF."""

    def fit(self, X, y=None):  # noqa: N803, ARG002
        return self

    def transform(self, X):  # noqa: N803
        return [canonicalize_url_for_ml(str(u)) for u in X]


def normalize_message_for_ml(text: str) -> str:
    nfc = unicodedata.normalize("NFC", text)
    return re.sub(r"\s+", " ", nfc).strip()


def devanagari_script_ratio(text: str) -> float:
    letters = [ch for ch in text if ch.isalpha()]
    if not letters:
        return 0.0
    dev = sum(1 for ch in letters if "\u0900" <= ch <= "\u097f")
    return dev / len(letters)
