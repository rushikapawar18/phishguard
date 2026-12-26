"""Rule-based phishing checks. Each hit adds points and a plain reason."""
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
BRANDS = {"paypal": "paypal.com", "amazon": "amazon", "google": "google.com",
          "microsoft": "microsoft.com", "apple": "apple.com", "sbi": "sbi.co.in",
          "hdfc": "hdfcbank.com", "icici": "icicibank.com", "netflix": "netflix.com"}
PATTERNS = [
    (r"\b(urgent|immediately|within 24 hours|suspended|blocked|final warning)\b", 15, "Pressures you to act fast"),
    (r"\b(password|otp|pin|cvv|card number|bank details|login)\b", 20, "Mentions passwords or payment details"),
    (r"\b(won|winner|lottery|prize|free gift|reward)\b", 10, "Promises a prize or reward"),
    (r"\bdear (customer|user|sir|member)\b", 8, "Uses a generic greeting"),
    (r"\.(exe|scr|js|vbs|bat|iso|apk)\b", 25, "Mentions a risky file type"),
]

def check_url(url):
    host = (urlparse(url).hostname or "").lower()
    hits = []
    if re.fullmatch(r"[\d.]+", host): hits.append((30, "Link uses a raw IP address"))
    if host in SHORTENERS: hits.append((20, "Link is shortened, hiding its destination"))
    if "@" in urlparse(url).netloc: hits.append((30, "Link contains '@' to disguise the real site"))
    if host.startswith("xn--") or ".xn--" in host: hits.append((30, "Link uses lookalike characters"))
    if url.startswith("http://"): hits.append((10, "Link is not encrypted (http)"))
    if host.count("-") >= 2 or host.count(".") >= 4: hits.append((10, "Domain looks unusually complex"))
    normal = host.translate(str.maketrans("013", "ole"))
    for brand, real in BRANDS.items():
        labels = re.split(r"[.-]", normal)
        official = (brand == "amazon" and re.search(r"(^|\.)amazon\.(com|in|co\.uk)$", host)) \
            or host == real or host.endswith("." + real)
        if brand in labels and not official:
            hits.append((35, f"Domain imitates {brand}"))
    return [(p, f"{reason}: {host}") for p, reason in hits]

def analyse(subject, sender, body, model):
    text = f"{subject}\n{body}"
    hits = [(p, r) for rx, p, r in PATTERNS if re.search(rx, text, re.I)]
    urls = list(dict.fromkeys(u.rstrip(".,)") for u in re.findall(r"https?://[^\s\"'<>]+", text)))
    for u in urls[:20]:
        try: hits += check_url(u)
        except ValueError: hits.append((20, "Contains a malformed link"))
    if re.search(r"@(gmail|yahoo|outlook|hotmail)\.", sender, re.I) and \
            any(re.search(rf"\b{b}\b", sender.split("@")[0], re.I) for b in BRANDS):
        hits.append((30, "Brand name sent from a free mail address"))
    phishing = min(100, sum(p for p, _ in hits))
    spam = round(100 * model.predict_proba([text])[0][list(model.classes_).index("spam")])
    if phishing >= 50: verdict = "Phishing"
    elif phishing >= 25: verdict = "Suspicious"
    elif spam >= 60: verdict = "Spam"
    else: verdict = "No strong warning signs"
    return {"verdict": verdict, "spam": spam, "phishing": phishing,
            "reasons": [r for _, r in hits], "links": urls}
