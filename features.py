# features.py
from urllib.parse import urlparse
import re

INVISIBLE_CHARS = ['\u200b','\u200c','\u200d','\u200e','\u200f']

def count_digits(s: str) -> int:
    return sum(c.isdigit() for c in s)

def count_letters(s: str) -> int:
    return sum(c.isalpha() for c in s)

def count_special_chars(s: str) -> int:
    return sum((not c.isalnum()) for c in s)

def has_http(s: str) -> int:
    return 1 if s.startswith("http://") or s.startswith("https://") else 0

def has_ip_address(url: str) -> int:
    try:
        hostname = urlparse(url).hostname or ""
        return 1 if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', hostname) else 0
    except:
        return 0

def is_shortened(url: str) -> int:
    shorteners = ["bit.ly","tinyurl.com","t.co","ow.ly","is.gd","buff.ly","goo.gl"]
    host = (urlparse(url).hostname or "").lower()
    return 1 if any(s in host for s in shorteners) else 0

def has_invisible_chars(url: str) -> int:
    return 1 if any(ch in url for ch in INVISIBLE_CHARS) else 0

def has_homoglyphs(url: str) -> int:
    return 1 if re.search(r'[\u0400-\u04FF]', url) else 0

def num_dots(url: str) -> int:
    return (urlparse(url).hostname or "").count('.')

def count_subdomains(url: str) -> int:
    host = (urlparse(url).hostname or "")
    parts = host.split('.'); return max(0, len(parts)-2) if host else 0

def suspicious_keywords(url: str) -> int:
    keywords = ["login","secure","account","update","verify","bank","confirm","signin","paypal","appleid"]
    u = url.lower()
    return sum(1 for k in keywords if k in u)

def extract_basic_features(url: str, use_network: bool=False) -> dict:
    u = url or ""
    feats = {
        "count_digits": count_digits(u),
        "count_letters": count_letters(u),
        "count_special_chars": count_special_chars(u),
        "has_http": has_http(u),
        "has_ip": has_ip_address(u),
        "is_shortened": is_shortened(u),
        "has_invisible_chars": has_invisible_chars(u),
        "has_homoglyphs": has_homoglyphs(u),
        "num_dots": num_dots(u),
        "subdomain_count": count_subdomains(u),
        "count_suspicious_keywords": suspicious_keywords(u),
        "url": u
    }
    feats["domain_age_days"] = -1
    feats["ssl_age_days"] = -1
    return feats