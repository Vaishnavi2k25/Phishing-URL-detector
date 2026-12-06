"""Machine learning part: turns a URL into numbers and predicts with a trained model."""
import math
import os
import re
from collections import Counter
from urllib.parse import urlsplit

import joblib

from detector import KEYWORDS, RISKY_TLDS, SHORTENERS, _ip_of, _registrable_domain

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "dots_in_host", "hyphens_in_host",
    "digits_in_host", "digit_ratio", "special_chars", "has_at", "is_ip", "punycode",
    "risky_tld", "shortener", "keyword_count", "host_entropy", "subdomain_depth",
]


def _parse(url):
    """Drop the scheme and 'www.' so the model cannot rely only on them."""
    rest = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", url.strip()).replace("\\", "/")
    rest = re.sub(r"(?i)^www\.", "", rest).rstrip("/")
    parts = urlsplit("http://" + rest)
    return rest, parts, (parts.hostname or "").rstrip(".")


def domain_of(url):
    host = _parse(url)[2]
    return host if _ip_of(host) else _registrable_domain(host)


def extract_features(url):
    rest, parts, host = _parse(url)
    if not host:
        raise ValueError("No host in URL")
    is_ip = _ip_of(host)
    counts = Counter(host)
    entropy = -sum(c / len(host) * math.log2(c / len(host)) for c in counts.values())
    domain = host if is_ip else _registrable_domain(host)
    return [
        len(rest), len(host), len(parts.path), host.count("."), host.count("-"),
        sum(c.isdigit() for c in host),
        sum(c.isdigit() for c in rest) / len(rest),
        len(re.findall(r"[?=&%_~]", rest)),
        int("@" in parts.netloc), int(is_ip), int("xn--" in host),
        int(host.rsplit(".", 1)[-1] in RISKY_TLDS), int(domain in SHORTENERS),
        sum(word in rest.lower() for word in KEYWORDS), entropy,
        0 if is_ip else len(host.split(".")) - len(domain.split(".")),
    ]


def load_model(path):
    # joblib files can run code when loaded: only load a model you trained yourself.
    return joblib.load(path) if os.path.exists(path) else None


def predict(bundle, url):
    """Return the model's opinion, or None if there is no model or no host."""
    if bundle is None or re.match(r"(?i)(javascript|data|vbscript):", url):
        return None
    model = bundle["model"]
    probabilities = model.predict_proba([extract_features(url)])[0]
    score = float(probabilities[list(model.classes_).index(1)])
    return {"phishing_score": round(score * 100), "demo": bundle["demo"]}
