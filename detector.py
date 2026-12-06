"""Rule-based phishing URL analyser.

The URL is only read as text. It is never opened or downloaded.
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import unquote, urlsplit

MAX_URL_LENGTH = 2048

# Brand -> domains that really belong to it. Extend this list as needed.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "google.co.uk", "google.de", "google.fr"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr",
               "amazon.co.jp", "amazon.ca", "amazonaws.com"},
    "apple": {"apple.com"},
    "icloud": {"icloud.com", "apple.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "flipkart": {"flipkart.com"},
    "paytm": {"paytm.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfcbank": {"hdfcbank.com", "hdfc.bank.in"},
    "icicibank": {"icicibank.com", "icici.bank.in"},
}
OFFICIAL_DOMAINS = set().union(*BRANDS.values())
# Real words that are one letter away from a brand.
NOT_TYPOS = {"apply", "ample", "maple", "appeal"}
LEVELS = ("low", "medium", "high", "critical")

TWO_PART_SUFFIXES = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "bank.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
    "co.jp", "com.br", "co.za", "co.nz", "com.sg",
}
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
              "work", "country", "link", "rest", "cam", "icu"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"}
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm",
            "password", "banking", "wallet", "suspended", "unlock", "kyc", "reward"]
RISKY_EXTENSIONS = (".exe", ".apk", ".scr", ".bat", ".msi", ".js", ".vbs", ".jar")


def _finding(title, detail, points):
    return {"title": title, "detail": detail, "points": points}


def _ip_of(host):
    """Return True if the host is an IP address, including disguised forms."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # e.g. http://3232235777 or http://0xC0A80101
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host))


def _registrable_domain(host):
    parts = host.split(".")
    size = 3 if ".".join(parts[-2:]) in TWO_PART_SUFFIXES else 2
    return ".".join(parts[-size:])


def _one_edit_apart(a, b):
    """One insert, delete, replace or swap of neighbouring letters."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        swapped = a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
        return a[i + 1:] == b[i + 1:] or swapped
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[i + 1:] == shorter[i:]


def _brand_check(host, domain, path):
    if domain in OFFICIAL_DOMAINS:
        return None
    name = domain.split(".")[0]
    lookalike = name.replace("0", "o").replace("1", "l").replace("3", "e") \
                    .replace("5", "s").replace("rn", "m").replace("vv", "w")
    tokens = re.split(r"[.\-]", host)

    for brand in BRANDS:
        misspelt = len(brand) >= 5 and (
            (lookalike == brand and name != brand)
            or (lookalike == brand.replace("l", "i") and name != lookalike)
            or (name not in NOT_TYPOS and _one_edit_apart(name, brand)))
        # catches paypa1 -> paypal, where 1 stands in for l
        if misspelt:
            return _finding("Look-alike domain",
                            f"'{name}' closely resembles the brand '{brand}'.", 60)
    # Fake spellings inside a longer name, e.g. paypa1-secure-login
    for token in tokens:
        swapped = token.translate(str.maketrans("013", "oie"))
        for variant in (swapped, token.replace("1", "l").replace("0", "o")):
            if variant != token and variant in BRANDS:
                return _finding("Look-alike brand spelling",
                                f"'{token}' imitates the brand '{variant}'.", 45)
    for brand in BRANDS:
        if brand in tokens or (len(brand) >= 6 and any(brand in t for t in tokens)):
            return _finding("Possible brand impersonation",
                            f"'{brand}' appears in the address, but the real domain is '{domain}'.", 45)
    for brand in BRANDS:
        if brand in re.split(r"[^a-z0-9]+", path.lower()):
            return _finding("Brand name in the path",
                            f"The path mentions '{brand}' on an unrelated domain.", 15)
    return None


def _entropy(text):
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def verdict_for(score):
    if score >= 75:
        return "critical", "Critical risk"
    if score >= 50:
        return "high", "High risk"
    if score >= 25:
        return "medium", "Medium risk"
    return "low", "Low risk"


# Check name -> finding titles that make it fail.
CHECKS = {
    "URL length": {"Very long URL"},
    "IP address": {"IP address instead of a name"},
    "HTTPS": {"No HTTPS"},
    "Keywords": {"Pressure or credential words"},
    "Subdomains": {"Many subdomains"},
    "URL shortener": {"Shortened link"},
    "Special characters": {"Many special characters", "'@' in the address", "Heavy encoding"},
    "Typosquatting": {"Look-alike domain", "Look-alike brand spelling",
                      "Possible brand impersonation", "International characters in domain"},
}


def _indicators(url, findings):
    titles = {f["title"] for f in findings}
    items = [{"name": name, "status": "warn" if titles & bad else "pass"}
             for name, bad in CHECKS.items()]
    if "://" not in url:
        items[2]["status"] = "unknown"  # no scheme typed, so HTTPS cannot be judged
    return items


def _result(url, host, domain, findings):
    score = min(100, sum(f["points"] for f in findings))
    level, label = verdict_for(score)
    findings.sort(key=lambda f: -f["points"])
    return {"url": url, "host": host, "domain": domain, "score": score,
            "level": level, "verdict": label, "findings": findings,
            "indicators": _indicators(url, findings) if host else []}


def analyze(raw_url):
    """Analyse a URL. Raises ValueError if the input is not a usable URL."""
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("Please enter a URL.")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL is longer than {MAX_URL_LENGTH} characters.")

    if re.match(r"(?i)(javascript|data|vbscript):", url):
        return _result(url, "", "", [_finding(
            "Script or data link",
            "This link can run code or show a hidden page instead of opening a website.", 80)])

    if any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("A URL cannot contain spaces or control characters.")

    has_scheme = "://" in url.split("?")[0].split("#")[0]
    # Browsers treat backslashes in web addresses as forward slashes.
    normalised = (url if has_scheme else "http://" + url).replace("\\", "/")
    try:
        parts = urlsplit(normalised)
        port = parts.port
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        raise ValueError("That URL is not valid.")

    if parts.scheme not in ("http", "https"):
        raise ValueError("Only http and https links are supported.")
    is_ip = _ip_of(host)
    if not host or (not is_ip and "." not in host):
        raise ValueError("Enter a full address such as example.com.")
    if not is_ip and not all(
            label and len(label) <= 63 and not label.startswith("-") and not label.endswith("-")
            and all(c.isalnum() or c in "-_" or not c.isascii() for c in label)
            for label in host.split(".")):
        raise ValueError("That domain name is not valid.")

    domain = host if is_ip else _registrable_domain(host)
    findings = []
    add = lambda *a: findings.append(_finding(*a))

    if has_scheme and parts.scheme == "http":
        add("No HTTPS", "Data sent to this site would not be encrypted.", 15)
    if "@" in parts.netloc:
        add("'@' in the address", f"Everything before '@' is ignored. The real host is '{host}'.", 40)
    if is_ip:
        add("IP address instead of a name", "Genuine services rarely ask you to visit a raw IP.", 40)
    else:
        if not host.isascii() or any(p.startswith("xn--") for p in host.split(".")):
            add("International characters in domain",
                "Letters from other alphabets can imitate familiar ones.", 35)
        brand = _brand_check(host, domain, parts.path)
        if brand:
            findings.append(brand)
        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            add("Higher-risk domain ending", f"'.{tld}' is often seen in abuse reports.", 20)
        if domain in SHORTENERS:
            add("Shortened link", "The true destination is hidden.", 30)
        depth = len(host.split(".")) - len(domain.split("."))
        if depth >= 3:
            add("Many subdomains", f"{depth} levels can bury the real domain.", 20)
        name = domain.split(".")[0]
        if host.count("-") >= 3:
            add("Many hyphens", "Long hyphenated names are common in fake sites.", 12)
        if len(name) >= 12 and _entropy(name) > 3.5:
            add("Random-looking domain", "The name looks machine generated.", 15)

    if port not in (None, 80, 443):
        add("Unusual port", f"The link uses port {port}.", 15)
    text = unquote(host + parts.path + "?" + parts.query).lower()
    words = [w for w in KEYWORDS if w in text]
    if words and domain not in OFFICIAL_DOMAINS:
        add("Pressure or credential words", "Contains: " + ", ".join(words[:5]) + ".",
            min(24, 8 * len(words)))
    if len(url) > 90:
        add("Very long URL", f"{len(url)} characters can hide the important part.", 10)
    if len(re.findall(r"[~!$*,;=&]", url)) > 8:
        add("Many special characters", "Unusual symbols can hide what a link does.", 10)
    if len(re.findall(r"%[0-9a-fA-F]{2}", url)) >= 5:
        add("Heavy encoding", "Many encoded characters can disguise content.", 12)
    if re.search(r"https?://", unquote(parts.path + "?" + parts.query), re.I):
        add("Second link inside the URL", "It may redirect you somewhere else.", 15)
    if parts.path.lower().endswith(RISKY_EXTENSIONS):
        add("Direct program download", "The link points to a file that can run on a device.", 30)

    return _result(url, host, domain, findings)
