import re

RULE_VERSION = "1.0"
NA = None  # "not assessed"

WEIGHTS = {  # item: (layer, weight, default effort)
    "availability": ("reliability", 0.200, 3),
    "web_vitals":   ("reliability", 0.150, 2),
    "certificate":  ("reliability", 0.100, 1),
    "domain":       ("reliability", 0.050, 1),
    "csp":          ("security", 0.150, 3),
    "hsts":         ("security", 0.125, 1),
    "clickjacking": ("security", 0.075, 1),
    "xcto":         ("security", 0.050, 1),
    "referrer":     ("security", 0.050, 1),
    "permissions":  ("security", 0.050, 1),
}
IMPACT_CLASS = {"brochure": 1.0, "enquiry": 1.5, "transactional": 2.0}
JOURNEY_ITEMS = {"availability", "certificate", "web_vitals"}
SECURITY_ITEMS = [k for k, v in WEIGHTS.items() if v[0] == "security"]

# ---------------- reliability grading ----------------
def grade_availability(pct):
    if pct is None: return NA
    if pct >= 99.9: return 100
    if pct >= 99.5: return 80
    if pct >= 99.0: return 50
    if pct >= 95.0: return 20
    return 0

def grade_certificate(days_left, valid=True):
    if days_left is None: return NA
    if not valid or days_left < 7: return 0
    if days_left <= 14: return 30
    if days_left <= 30: return 60
    return 100

def grade_domain(days_left):
    if days_left is None: return NA
    if days_left < 14: return 0
    if days_left <= 29: return 30
    if days_left <= 60: return 60
    return 100

def _band(v, good, poor):
    if v is None: return None
    if v <= good: return "good"
    if v <= poor: return "ni"
    return "poor"

def grade_web_vitals(lcp_s=None, inp_ms=None, cls=None):
    bands = [b for b in (_band(lcp_s, 2.5, 4.0), _band(inp_ms, 200, 500),
                         _band(cls, 0.1, 0.25)) if b is not None]
    if not bands: return NA
    if "poor" in bands: return 0
    if "ni" in bands: return 50
    return 100

# ---------------- security header grading ----------------
SIX_MONTHS = 15_768_000

def grade_hsts(value):
    if value is None: return 0
    m = re.search(r'(?i)(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', value)
    if not m: return 0
    age = int(m.group(1))
    if age == 0: return 0
    g = 40 if age < SIX_MONTHS else 80
    tokens = {t.strip().lower() for t in value.split(";")}
    if "includesubdomains" in tokens: g += 10
    if "preload" in tokens: g += 10
    return min(g, 100)

def _parse_csp(value):
    d = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks:
            name = toks[0].lower()
            if name not in d:  # browsers use the first occurrence
                d[name] = [t.lower() for t in toks[1:]]
    return d

BROAD = {"*", "http:", "https:", "data:"}

def grade_csp(enforced=None, report_only=None):
    if enforced is None or not enforced.strip():
        if report_only and report_only.strip(): return 20
        return 0
    d = _parse_csp(enforced)
    if not d: return 0
    src = d.get("script-src", d.get("default-src"))
    if src is None: return 30
    has_nonce_hash = any(re.match(r"'(nonce-|sha256-|sha384-|sha512-)", s) for s in src)
    if "'unsafe-eval'" in src: return 30
    if "'unsafe-inline'" in src and not has_nonce_hash: return 30
    if any(s in BROAD for s in src): return 30
    if has_nonce_hash: return 100
    if d.get("default-src") == ["'none'"]: return 100
    return 70

def csp_has_frame_ancestors(enforced):
    return bool(enforced) and "frame-ancestors" in _parse_csp(enforced)

def grade_xcto(value):
    return 100 if value is not None and value.strip().lower() == "nosniff" else 0

def grade_clickjacking(xfo=None, enforced_csp=None):
    if csp_has_frame_ancestors(enforced_csp): return 100
    if xfo is None: return 0
    return 100 if xfo.strip().upper() in ("DENY", "SAMEORIGIN") else 30

REF_STRONG = {"no-referrer", "same-origin", "strict-origin",
              "strict-origin-when-cross-origin"}
REF_MEDIUM = {"origin", "no-referrer-when-downgrade", "origin-when-cross-origin"}

def grade_referrer(value):
    if value is None: return 50
    rec = [t.strip().lower() for t in value.split(",")
           if t.strip().lower() in REF_STRONG | REF_MEDIUM | {"unsafe-url"}]
    if not rec: return 50
    last = rec[-1]
    if last == "unsafe-url": return 0
    return 100 if last in REF_STRONG else 60

_PP_ITEM = re.compile(r'^[a-z][a-z0-9-]*=(\*|\(\s*(\*|self|"[^"]*"|\s)*\)|self)$', re.I)

def grade_permissions(value):
    if value is None or not value.strip(): return 0
    items = [i.strip() for i in value.split(",")]
    return 100 if all(_PP_ITEM.match(i) for i in items) else 0

# ---------------- scoring, ranking, flags ----------------
def score_site(grades, impact_class="brochure", efforts=None):
    efforts = efforts or {}
    b_class = IMPACT_CLASS[impact_class]
    assessed = {k: g for k, g in grades.items() if g is not NA}
    coverage = sum(WEIGHTS[k][1] for k in assessed)
    def layer(items):
        w = sum(WEIGHTS[k][1] for k in items)
        if not w:
            return NA
        return round(sum(WEIGHTS[k][1] * assessed[k] for k in items) / w, 4)
    overall = layer(list(assessed))
    rel = layer([k for k in assessed if WEIGHTS[k][0] == "reliability"])
    sec = layer([k for k in assessed if WEIGHTS[k][0] == "security"])
    findings = []
    for k, g in assessed.items():
        loss = WEIGHTS[k][1] * (100 - g)
        if loss <= 0: continue
        b = b_class if k in JOURNEY_ITEMS else 1.0
        e = efforts.get(k, WEIGHTS[k][2])
        findings.append({"item": k, "loss": round(loss, 4), "b": b, "effort": e,
                         "priority": round(loss * b / e, 4),
                         "impact_loss": round(loss * b, 4)})
    findings.sort(key=lambda f: (-f["priority"], -f["impact_loss"]))
    return {"score": overall, "reliability": rel, "security": sec,
            "coverage": round(coverage, 4), "findings": findings}

def critical_flags(availability_pct=None, cert_days=None, cert_valid=True,
                   header_grades=None):
    flags = []
    if availability_pct is not None and availability_pct < 95.0:
        flags.append("availability")
    if cert_days is not None and (not cert_valid or cert_days < 7):
        flags.append("certificate")
    zeros = sum(1 for k in SECURITY_ITEMS if (header_grades or {}).get(k) == 0)
    if header_grades and zeros >= 3:
        flags.append("headers")
    return flags

def confirmed_outages(probes):
    """probes: list of booleans (True = success). Returns indices at which an
    outage incident opens (second consecutive failure). One incident per run."""
    opened, run = [], 0
    for i, ok in enumerate(probes):
        run = 0 if ok else run + 1
        if run == 2: opened.append(i)
    return opened


# ===================== 123 verification cases =====================
CASES = []  # (group, description, actual_fn, expected)
def case(group, desc, fn, expected): CASES.append((group, desc, fn, expected))

A = "Availability, certificate and domain expiry"
for pct, exp in [(100, 100), (99.9, 100), (99.89, 80), (99.5, 80), (99.49, 50), (99.0, 50),
                 (98.99, 20), (95.0, 20), (94.99, 0), (0, 0), (None, NA)]:
    case(A, f"availability {pct}", lambda p=pct: grade_availability(p), exp)
for d, v, exp in [(31, True, 100), (30, True, 60), (15, True, 60), (14, True, 30),
                  (7, True, 30), (6, True, 0), (-1, True, 0), (200, False, 0), (None, True, NA)]:
    case(A, f"certificate {d} valid={v}", lambda d=d, v=v: grade_certificate(d, v), exp)
for d, exp in [(61, 100), (60, 60), (30, 60), (29, 30), (14, 30), (13, 0), (0, 0),
               (-5, 0), (None, NA)]:
    case(A, f"domain {d}", lambda d=d: grade_domain(d), exp)

B = "Web vitals"
for args, exp in [((2.5, 200, 0.1), 100), ((2.6, 200, 0.1), 50), ((4.0, 150, 0.05), 50),
                  ((4.1, 150, 0.05), 0), ((1.0, 201, 0.0), 50), ((1.0, 500, 0.0), 50),
                  ((1.0, 501, 0.0), 0), ((1.0, 100, 0.11), 50), ((1.0, 100, 0.26), 0),
                  ((2.0, None, None), 100), ((None, None, None), NA)]:
    case(B, f"vitals {args}", lambda a=args: grade_web_vitals(*a), exp)

C = "Strict-Transport-Security"
for v, exp in [(None, 0), ("", 0), ("max-age=0", 0), ("includeSubDomains", 0),
               ("max-age=abc", 0),
               ("max-age=3600", 40), ("max-age=15767999", 40), ("max-age=15768000", 80),
               ("max-age=31536000; includeSubDomains", 90),
               ("max-age=31536000; includeSubDomains; preload", 100),
               ("MAX-AGE=31536000; INCLUDESUBDOMAINS", 90),
               ('max-age="3600"; preload', 50)]:
    case(C, f"HSTS {v!r}", lambda v=v: grade_hsts(v), exp)

D = "Content-Security-Policy"
for enf, ro, exp in [
    (None, None, 0), ("", None, 0), (None, "default-src 'self'", 20),
    ("img-src 'self'", None, 30), ("default-src 'self' 'unsafe-eval'", None, 30),
    ("script-src 'self' 'unsafe-inline'", None, 30), ("script-src *", None, 30),
    ("script-src https:", None, 30), ("script-src 'self' data:", None, 30),
    ("default-src http:", None, 30), ("default-src 'self'", None, 70),
    ("script-src 'self' cdn.example.com; object-src 'none'", None, 70),
    ("script-src 'nonce-abc123'", None, 100), ("script-src 'sha256-xyz='", None, 100),
    ("script-src 'nonce-abc' 'unsafe-inline'", None, 100),
    ("script-src 'nonce-abc' 'unsafe-eval'", None, 30),
    ("default-src 'none'", None, 100),
    ("DEFAULT-SRC 'SELF'; SCRIPT-SRC 'NONCE-Q1'", None, 100)]:
    case(D, f"CSP {enf!r} ro={ro!r}", lambda e=enf, r=ro: grade_csp(e, r), exp)

E = "X-Content-Type-Options, clickjacking, Referrer-Policy and Permissions-Policy"
for v, exp in [(None, 0), ("nosniff", 100), ("NoSniff", 100), (" nosniff ", 100),
               ("sniff", 0), ("", 0)]:
    case(E, f"XCTO {v!r}", lambda v=v: grade_xcto(v), exp)
for xfo, csp, exp in [(None, None, 0), ("DENY", None, 100), ("sameorigin", None, 100),
                      ("ALLOW-FROM https://a.com", None, 30), ("garbage", None, 30),
                      (None, "frame-ancestors 'self'", 100),
                      ("garbage", "frame-ancestors 'none'", 100)]:
    case(E, f"clickjacking xfo={xfo!r} csp={csp!r}",
         lambda x=xfo, c=csp: grade_clickjacking(x, c), exp)
for v, exp in [(None, 50), ("unsafe-url", 0), ("bogus", 50), ("origin", 60),
               ("no-referrer-when-downgrade", 60), ("origin-when-cross-origin", 60),
               ("strict-origin-when-cross-origin", 100), ("unsafe-url, no-referrer", 100),
               ("no-referrer, unsafe-url, bogus", 0)]:
    case(E, f"Referrer {v!r}", lambda v=v: grade_referrer(v), exp)
for v, exp in [(None, 0), ("", 0), ("geolocation=()", 100),
               ("camera=(self), microphone=()", 100), ("fullscreen=*", 100),
               ('geolocation=(self "https://a.com")', 100), ("geolocation", 0)]:
    case(E, f"Permissions {v!r}", lambda v=v: grade_permissions(v), exp)

# --- Site X: the constructed test case used in the worked demonstration ---
SITE_X = {"availability": 50, "web_vitals": 0, "certificate": 100, "domain": 100,
          "csp": 30, "hsts": 40, "clickjacking": 100, "xcto": 100, "referrer": 0,
          "permissions": 100}
F = "Site score, ranking and not-assessed handling"
rx = lambda cls="transactional", g=SITE_X: score_site(g, cls)
order = lambda r: [f["item"] for f in r["findings"]]
case(F, "Site X overall score", lambda: rx()["score"], 52.0)
case(F, "Site X reliability layer", lambda: rx()["reliability"], 50.0)
case(F, "Site X security layer", lambda: rx()["security"], 54.0)
case(F, "Site X coverage", lambda: rx()["coverage"], 1.0)
case(F, "Site X ranking, transactional", lambda: order(rx()),
     ["web_vitals", "hsts", "availability", "referrer", "csp"])
case(F, "Site X web-vitals priority", lambda: rx()["findings"][0]["priority"], 15.0)
case(F, "Site X ranking, brochure (b = 1.0)", lambda: order(rx("brochure")),
     ["web_vitals", "hsts", "referrer", "csp", "availability"])
case(F, "Site X ranking, enquiry (b = 1.5)", lambda: order(rx("enquiry")),
     ["web_vitals", "hsts", "availability", "referrer", "csp"])
NA_X = dict(SITE_X, domain=NA)
case(F, "domain not assessed: score", lambda: round(rx(g=NA_X)["score"], 1), 49.5)
case(F, "domain not assessed: coverage", lambda: rx(g=NA_X)["coverage"], 0.95)
PERFECT = {k: 100 for k in WEIGHTS}
case(F, "all perfect site",
     lambda: (rx(g=PERFECT)["score"], len(rx(g=PERFECT)["findings"])), (100.0, 0))
case(F, "tie broken by impact-weighted loss",
     lambda: order(score_site({"hsts": 40, "referrer": 0, "xcto": 100, "permissions": 100,
                               "clickjacking": 100, "csp": 100, "availability": 100,
                               "web_vitals": 100, "certificate": 100, "domain": 100},
                              "brochure", efforts={"hsts": 1.5})), ["hsts", "referrer"])

G = "Critical conditions"
case(G, "availability 94.9%", lambda: critical_flags(availability_pct=94.9),
     ["availability"])
case(G, "availability 95.0%", lambda: critical_flags(availability_pct=95.0), [])
case(G, "certificate 6 days", lambda: critical_flags(cert_days=6), ["certificate"])
case(G, "certificate invalid", lambda: critical_flags(cert_days=90, cert_valid=False),
     ["certificate"])
THREE_ZERO = {"csp": 0, "hsts": 0, "referrer": 0, "xcto": 100, "clickjacking": 100,
              "permissions": 100}
case(G, "three headers at zero", lambda: critical_flags(header_grades=THREE_ZERO),
     ["headers"])

H = "Two-failure confirmation rule"
T, X_ = True, False
for probes, exp in [([T, T, T], []), ([X_], []), ([X_, T, X_, T], []), ([X_, X_], [1]),
                    ([T, X_, X_, X_, X_], [2]), ([X_, X_, T, X_, X_], [1, 4]),
                    ([], [])]:
    case(H, f"probes {probes}", lambda p=probes: confirmed_outages(p), exp)

# ===================== run: reproduce the verification table =====================
if __name__ == "__main__":
    groups, fails = {}, []
    for g, d, fn, exp in CASES:
        got = fn()
        if isinstance(exp, float) and got is not None:
            ok = abs(got - exp) < 1e-9
        else:
            ok = got == exp
        groups.setdefault(g, [0, 0]); groups[g][0] += 1; groups[g][1] += ok
        if not ok: fails.append((g, d, exp, got))
    print("Verification Results by Group of Cases")
    print(f"{'Group of cases':76s} {'Cases':>5s} {'Passed':>6s}")
    for g, (n, p) in groups.items(): print(f"{g:76s} {n:5d} {p:6d}")
    print(f"{'Total':76s} {len(CASES):5d} {sum(p for _, p in groups.values()):6d}")
    for f in fails: print("FAIL:", f)
