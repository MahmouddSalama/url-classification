import re
import tldextract
from urllib.parse import urlparse, parse_qs

# Common URL-based tech indicators (checked only in the URL string)
COMMON_TECH_PATTERNS = {
    "wordpress": ["wp-content", "wp-includes", "wp-json"],
    "jquery": ["jquery.js", "jquery.min.js", "jQuery"],
    "google_analytics": ["googletagmanager.com/gtag", "google-analytics.com/analytics.js", "gtag("],
    "google_tag_manager": ["googletagmanager.com/gtm.js"],
    "google_fonts": ["fonts.googleapis.com"],
    "react": ["react.production.min.js", "data-reactroot", "id=\"root\""],
    "angular": ["ng-app", "angular.min.js"],
    "vue": ["vue.min.js", "id=\"app\" v-"],
    "bootstrap": ["bootstrap.min.css", "bootstrap.js"],
    "php": [".php"],
    "asp_net": [".aspx"],
    "shopify": ["cdn.shopify.com", "shopify"],
    "drupal": ["sites/default/files", "Drupal.settings"],
    "wix": ["static.parastorage.com", "wix.com"],
}

# Keywords often found in phishing URLs, based on the provided dataset
PHISHING_KEYWORDS = {
    "paypal": ["paypal"],
    "login": ["login", "signin", "log-in", "log_in"],
    "secure": ["secure", "security", "verify", "validation"],
    "account": ["account", "update", "confirm", "verification"],
    "cgi_bin": ["cgi-bin", "webscr", "cmd=_login"],
    "battle_net": ["battle.net", "app=com-d3"],
    "executables": [".exe", ".jar", ".zip", ".rar", ".tar.gz"],
    "aol": ["aol"],
    "dropbox": ["dropbox"],
    "alibaba": ["alibaba"],
}

# TLDs often associated with phishing campaigns
SUSPICIOUS_TLDS = {
    'xyz', 'top', 'pw', 'info', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'link', 'su', 'ru'
}


def extract_basic_url_features(url: str) -> dict:
    """
    Extract basic structural features from a URL — purely from text, no network calls.
    Always returns numeric features.
    """
    # Define a default dictionary with all possible features set to 0
    default_features = {
        "url_length": 0, "domain_length": 0, "path_length": 0, "tld_length": 0,
        "query_length": 0, "count_dots": 0, "count_hyphens": 0, "count_slashes": 0,
        "count_query": 0, "count_at": 0, "count_double_slash_path": 0, "count_digits": 0,
        "has_https": 0, "is_ip": 0, "num_subdomain_parts": 0, "num_query_params": 0,
        "is_suspicious_tld": 0,
    }

    if not isinstance(url, str) or not url.strip():
        return default_features

    try:
        parsed = urlparse(url)
        ext = tldextract.extract(url)
        domain = ext.registered_domain
        path = parsed.path or ""
        query = parsed.query or ""

        features = {
            "url_length": len(url),
            "domain_length": len(domain),
            "path_length": len(path),
            "tld_length": len(ext.suffix),
            "query_length": len(query),
            "count_dots": url.count('.'),
            "count_hyphens": url.count('-'),
            "count_slashes": url.count('/'),
            "count_query": url.count('?'),
            "count_at": url.count('@'),
            "count_double_slash_path": path.count('//'),
            "count_digits": sum(c.isdigit() for c in url),
            "has_https": 1 if parsed.scheme == 'https' else 0,
            "is_ip": 1 if re.match(r'^\d+\.\d+\.\d+\.\d+$', ext.domain) else 0,
            "num_subdomain_parts": len(ext.subdomain.split('.')) if ext.subdomain else 0,
            "num_query_params": len(parse_qs(query)) if query else 0,
            "is_suspicious_tld": 1 if ext.suffix in SUSPICIOUS_TLDS else 0,
        }
        return features
    except Exception:
        # In case of parsing failure, return zeroed features
        return default_features


def detect_keywords_from_url_string(url: str, patterns_dict: dict) -> dict:
    """
    Generic function to detect keywords in a URL string from a given dictionary of patterns.
    """
    found = {}
    if not isinstance(url, str):
        return found
    text = url.lower()
    for key, patterns in patterns_dict.items():
        if any(p.lower() in text for p in patterns):
            found[key] = 1
    return found


def extract_all_features(url: str, fetch_html=False):
    """
    Extract a comprehensive set of URL-based features (structure + tech + phishing hints).
    The 'fetch_html' argument is ignored for compatibility — no link is opened.
    """
    features = extract_basic_url_features(url)
    
    # Detect standard technologies
    techs = detect_keywords_from_url_string(url, COMMON_TECH_PATTERNS)
    features.update(techs)
    
    # Detect phishing-related keywords
    phishing_hints = detect_keywords_from_url_string(url, PHISHING_KEYWORDS)
    features.update(phishing_hints)
    
    return features


def normalize_name(s: str) -> str:
    """Normalize feature names to lowercase and safe characters."""
    return re.sub(r'[^a-z0-9_]+', '_', s.strip().lower())


def vectorize_features_dicts(dicts, feature_list=None):
    """
    Convert list of dicts into numeric matrix (list of lists) + feature names.
    """
    if not dicts:
        return [], []

    if feature_list is None:
        featset = set()
        for d in dicts:
            featset.update(d.keys())
        feature_list = sorted(list(featset))

    matrix = []
    for d in dicts:
        row = [d.get(f, 0) for f in feature_list]
        matrix.append(row)

    return matrix, feature_list