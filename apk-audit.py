#!/usr/bin/env python3
"""
apk-audit — Automated Android APK security auditor.

Runs MobSF, secret scanning, manifest analysis, and code pattern checks against
an APK/XAPK/AAB file, then produces a unified security report mapped to OWASP MASVS.

Designed for security engineers auditing a client's app, or developers checking
their own app before release. Requires no manual browser interaction.

Requirements:
  pip install requests
  MobSF      — https://github.com/MobSF/Mobile-Security-Framework-MobSF
  apktool    — https://apktool.org
  apkleaks   — pip install apkleaks  (optional)

Usage:
  apk-audit target.apk
  apk-audit target.xapk --output ./reports/
  apk-audit target.apk  --no-mobsf --min-severity HIGH
  apk-audit target.apk  --mobsf-url http://127.0.0.1:8001

Environment variables:
  MOBSF_API_KEY   Override auto-detected MobSF key
  MOBSF_URL       MobSF server URL  (default: http://127.0.0.1:8001)
  MOBSF_HOME      Path to MobSF installation directory (for auto-start)

License: MIT
Project: https://github.com/YOUR_USERNAME/apk-audit
"""

import argparse
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from pathlib import Path

try:
    import requests
except ImportError:
    print("[!] Missing dependency: pip install requests")
    sys.exit(1)

VERSION = "0.1.0"
MOBSF_DEFAULT_URL = os.environ.get("MOBSF_URL", "http://127.0.0.1:8001")
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}
SUPPORTED = {".apk", ".xapk", ".aab"}

TEXT_EXTENSIONS = {
    ".xml", ".json", ".txt", ".properties", ".html", ".js",
    ".yaml", ".yml", ".cfg", ".conf", ".gradle", ".plist",
    ".kt", ".java", ".env", ".proto",
}
MAX_TEXT_BYTES = 4 * 1024 * 1024


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class Finding:
    title: str
    severity: str       # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category: str       # secrets | manifest | crypto | webview | storage | network | mobsf
    masvs: str = ""
    cwe: str = ""
    description: str = ""
    file: str = ""
    value: str = ""
    context: str = ""
    remediation: str = ""

@dataclass
class AuditResult:
    file_name: str = ""
    file_type: str = ""
    app_name: str = ""
    package_name: str = ""
    version: str = ""
    findings: list = field(default_factory=list)
    mobsf_score: str = ""
    scan_stats: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)


# ── Secret patterns ───────────────────────────────────────────────────────────

@dataclass
class SecretPattern:
    name: str
    regex: str
    severity: str
    title: str
    masvs: str
    remediation: str
    cwe: str = "CWE-798"
    case_sensitive: bool = False

SECRET_PATTERNS = [
    SecretPattern("aws_access_key", r"AKIA[0-9A-Z]{16}", "CRITICAL",
        "AWS IAM Access Key", "MSTG-STORAGE-14",
        "Rotate the key immediately in the AWS Console. Use IAM roles or AWS Secrets Manager.",
        case_sensitive=True),
    SecretPattern("aws_sts_token", r"ASIA[0-9A-Z]{16}", "HIGH",
        "AWS STS Session Token", "MSTG-STORAGE-14",
        "STS tokens are short-lived but signal AWS credentials are being hardcoded. Use IAM roles.",
        case_sensitive=True),
    SecretPattern("google_api_key", r"AIzaSy[0-9A-Za-z_\-]{20,}", "HIGH",
        "Google / Firebase API Key", "MSTG-STORAGE-14",
        "Restrict the key in Google Cloud Console to specific APIs and the app's package + SHA-1.",
        case_sensitive=True),
    SecretPattern("firebase_db_url", r"https://[a-z0-9\-]+\.firebaseio\.com", "MEDIUM",
        "Firebase Realtime DB URL", "MSTG-NETWORK-3",
        "Verify Firebase Security Rules require authentication. Open test: curl DATABASE_URL/.json"),
    SecretPattern("stripe_live_secret", r"sk_live_[0-9a-zA-Z]{20,}", "CRITICAL",
        "Stripe Live Secret Key", "MSTG-STORAGE-14",
        "Rotate immediately at dashboard.stripe.com. Move payment processing to a backend server.",
        case_sensitive=True),
    SecretPattern("stripe_live_pub", r"pk_live_[0-9a-zA-Z]{20,}", "HIGH",
        "Stripe Live Publishable Key", "MSTG-STORAGE-14",
        "Publishable keys are lower risk, but confirm no secret key is also present.",
        case_sensitive=True),
    SecretPattern("stripe_test_secret", r"sk_test_[0-9a-zA-Z]{20,}", "MEDIUM",
        "Stripe Test Secret Key", "MSTG-STORAGE-14",
        "Test key — no production exposure, but indicates poor secrets hygiene.",
        case_sensitive=True),
    SecretPattern("sendgrid_key", r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}", "CRITICAL",
        "SendGrid API Key", "MSTG-STORAGE-14",
        "Rotate at app.sendgrid.com. Move email sending to a backend service.",
        case_sensitive=True),
    SecretPattern("github_pat", r"(ghp_|ghs_|gho_|ghu_)[a-zA-Z0-9]{36,}", "CRITICAL",
        "GitHub Personal Access Token", "MSTG-STORAGE-14",
        "Revoke immediately at github.com/settings/tokens. Audit recent repository access.",
        case_sensitive=True),
    SecretPattern("slack_token", r"xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24,}", "CRITICAL",
        "Slack Token", "MSTG-STORAGE-14",
        "Revoke at api.slack.com/apps. Audit workspace for unauthorized access.",
        case_sensitive=True),
    # bare EAA matches PNG base64 chunks — require a key name before it
    SecretPattern("facebook_token",
        r'(?:access_token|facebook_token|fb_token|PAGE_ACCESS_TOKEN)["\s=:]+EAA[0-9A-Za-z]{20,}',
        "HIGH", "Facebook Access Token", "MSTG-STORAGE-14",
        "Rotate at developers.facebook.com. Use short-lived tokens with minimal permissions."),
    SecretPattern("openai_key", r"sk-[a-zA-Z0-9]{48}(?![a-zA-Z0-9_\-])", "CRITICAL",
        "OpenAI API Key", "MSTG-STORAGE-14",
        "Revoke at platform.openai.com/api-keys. Proxy all LLM calls through your backend.",
        case_sensitive=True),
    SecretPattern("openai_key_proj", r"sk-proj-[a-zA-Z0-9_\-]{80,}", "CRITICAL",
        "OpenAI Project Key", "MSTG-STORAGE-14",
        "Revoke at platform.openai.com/api-keys. Proxy all LLM calls through your backend.",
        case_sensitive=True),
    SecretPattern("mapbox_token", r"pk\.[a-zA-Z0-9]{60,}\.[a-zA-Z0-9]{20,}", "HIGH",
        "Mapbox Access Token", "MSTG-STORAGE-14",
        "Restrict the token to allowed URLs at account.mapbox.com/access-tokens.",
        case_sensitive=True),
    SecretPattern("twilio_sid", r"(?<![0-9a-fA-F])AC[0-9a-f]{32}(?![0-9a-fA-F])", "HIGH",
        "Twilio Account SID", "MSTG-STORAGE-14",
        "Rotate at console.twilio.com. Move SMS/call logic to a backend service.",
        case_sensitive=True),
    SecretPattern("private_key",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "CRITICAL", "Private Key Material", "MSTG-CRYPTO-1",
        "Private keys must never be bundled in client apps. Verify the full PEM block exists (not a parser constant).",
        cwe="CWE-321"),
    SecretPattern("jwt_token",
        r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        "MEDIUM", "Hardcoded JWT", "MSTG-AUTH-2",
        "Decode at jwt.io to check expiry. If unexpired, treat as compromised and rotate.",
        cwe="CWE-522", case_sensitive=True),
    SecretPattern("bearer_token",
        r'[Aa]uthorization["\s:]+Bearer\s+[A-Za-z0-9_\-\.]{20,}',
        "MEDIUM", "Hardcoded Bearer Token", "MSTG-AUTH-2",
        "Replay against the API to confirm validity. Rotate and move to a runtime auth flow.",
        cwe="CWE-522"),
    # exclude \n\r — DEX string extractor joins printable runs with \n, patterns
    # without this exclusion match across unrelated string boundaries
    SecretPattern("hardcoded_password",
        r'(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\'\n\r]{6,})["\']',
        "HIGH", "Hardcoded Password", "MSTG-AUTH-2",
        "Remove hardcoded credential. Use a proper authentication flow or secrets manager.",
        cwe="CWE-259"),
    SecretPattern("hardcoded_secret",
        r'(?:secret|api_key|apikey|api-key|token)\s*[=:]\s*["\']([^"\'\n\r]{8,})["\']',
        "MEDIUM", "Hardcoded Secret / Token", "MSTG-STORAGE-14",
        "Move secrets server-side. Use Android Keystore for any client-side key material.",
        cwe="CWE-798"),
    SecretPattern("hardcoded_auth",
        r'(?:auth_token|access_token|client_secret)\s*[=:]\s*["\']([^"\'\n\r]{8,})["\']',
        "HIGH", "Hardcoded Auth Token", "MSTG-AUTH-2",
        "Move to a runtime authentication flow. Never embed credentials in compiled code.",
        cwe="CWE-522"),
    SecretPattern("generic_live_key",
        r"[a-z][a-z0-9]{1,8}_(?:live|prod|production)_[A-Za-z0-9_\-]{20,}",
        "HIGH", "Generic Live API Key", "MSTG-STORAGE-14",
        "Rotate the key and move it server-side. Never embed live credentials in client code.",
        case_sensitive=True),
]

_PLACEHOLDER_RE = re.compile(
    r'^(?:[x\-]{6,}|[0\-]{6,}|your[_\- ]|example[_\- ]|sample[_\- ]|dummy|placeholder'
    r'|insert[_\- ]|<[^>]+>|\$\{[^}]+\}|test[_\- ]key|demo)',
    re.IGNORECASE,
)

def _compile_secrets():
    out = []
    for p in SECRET_PATTERNS:
        flags = re.DOTALL if p.case_sensitive else re.DOTALL | re.IGNORECASE
        out.append((p, re.compile(p.regex, flags)))
    return out

COMPILED_SECRETS = _compile_secrets()


# ── Entropy-based secret detection ───────────────────────────────────────────

def _shannon_entropy(s):
    if not s:
        return 0.0
    freq = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

_ENTROPY_SKIP = re.compile(
    r'^[0-9a-f]{32,}'
    r'|^[0-9A-F]{32,}'
    r'|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-'
    r'|^https?://'
    r'|^\d+\.\d+\.\d+'
    r'|^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}'
    r'|^[A-Za-z0-9+/]{60,}={0,2}$'
    r'|^[A-Za-z0-9\-_]{60,}$'
    r'|^(SSL|TLS)_'
    r'|^Base_[Vv][0-9]+'
    r'|_(Material3?|AppCompat|MaterialComponents'
    r'|ThemeOverlay|Widget|TextAppearance|Animation'
    r'|ShapeAppearance|BottomSheet|SideSheet'
    r'|Toolbar|NavBar|M3_Comp|M3_Sys|_M3_)_',
    re.IGNORECASE,
)

_SQL_KEYWORDS = re.compile(
    r'\b(SELECT|INSERT|UPDATE|DELETE|CREATE|TABLE|FROM|WHERE|PRIMARY|FOREIGN'
    r'|REFERENCES|CASCADE|IGNORE|INDEX|NOT NULL|LIMIT|ORDER BY|GROUP BY)\b',
    re.IGNORECASE,
)


def _is_secret_shaped(s):
    if ' ' in s:
        return False
    if s.endswith(('.java', '.kt', '.class')):
        return False
    if any(c in s for c in (',', '/', ';', '<', '>', '(', ')', '@', '=', '$')):
        return False
    alnum = sum(1 for c in s if c.isalnum() or c in '_-')
    if alnum / len(s) < 0.90:
        return False
    if s.startswith('__') or '--' in s:
        return False
    n_sep = s.count('_') + s.count('-')
    if n_sep == 0:
        return False
    if len(s) < 40 and n_sep < 2:
        return False
    has_upper = bool(re.search(r'[A-Z]', s))
    has_lower = bool(re.search(r'[a-z]', s))
    has_digit = bool(re.search(r'[0-9]', s))
    return has_upper and has_lower and has_digit


def _scan_entropy(strings_block, source_label, seen_global):
    findings = []
    for raw in strings_block.splitlines():
        s = raw.lstrip('!"#$%&\'()*+,-./0123456789:;<=>?@').strip()
        if len(s) < 24 or len(s) > 120:
            continue
        if _ENTROPY_SKIP.search(s):
            continue
        if _SQL_KEYWORDS.search(s):
            continue
        if not _is_secret_shaped(s):
            continue
        e = _shannon_entropy(s)
        if e < 4.0:
            continue
        if any(pat.search(s) for _, pat in COMPILED_SECRETS):
            continue
        k = ("entropy_secret", s[:80])
        if k in seen_global:
            continue
        seen_global.add(k)
        findings.append(Finding(
            title="High-Entropy String",
            severity="MEDIUM",
            category="secrets",
            masvs="MSTG-STORAGE-14",
            cwe="CWE-798",
            description=f"High-entropy string (entropy={e:.2f} bits/char) — verify manually",
            file=source_label,
            value=s[:150],
            context=s[:220],
            remediation="Inspect the string manually. If it is a secret or API key, rotate it and move it server-side.",
        ))
    return findings


# ── Crypto / WebView / storage patterns ──────────────────────────────────────

# (name, regex, severity, title, masvs, remediation, cwe)
CRYPTO_PATTERNS = [
    ("ecb_mode", r'AES/ECB|Cipher\.getInstance\(["\']AES["\']',
     "HIGH", "Insecure Cipher Mode (ECB)", "MSTG-CRYPTO-2",
     "ECB produces identical ciphertext for identical plaintext blocks. Use AES/GCM.", "CWE-327"),
    ("md5_hash", r'MessageDigest\.getInstance\(["\']MD5["\']',
     "HIGH", "MD5 Used for Hashing", "MSTG-CRYPTO-4",
     "MD5 is broken. For passwords use bcrypt/Argon2; for integrity use SHA-256+.", "CWE-328"),
    ("sha1_hash", r'MessageDigest\.getInstance\(["\']SHA-1["\']',
     "MEDIUM", "SHA-1 Used for Hashing", "MSTG-CRYPTO-4",
     "SHA-1 is deprecated for cryptographic use. Migrate to SHA-256 or higher.", "CWE-328"),
    ("hardcoded_iv", r'IvParameterSpec\(new byte\[\]\{[0-9, ]+\}\)',
     "HIGH", "Hardcoded IV / Initialization Vector", "MSTG-CRYPTO-3",
     "A static IV makes CBC encryption deterministic. Generate a random IV per encryption.", "CWE-329"),
    ("weak_random", r'\bnew Random\(\)|\bMath\.random\(\)',
     "MEDIUM", "Non-Cryptographic RNG", "MSTG-CRYPTO-6",
     "java.util.Random is not cryptographically secure. Use java.security.SecureRandom.", "CWE-338"),
    ("des_cipher", r'Cipher\.getInstance\(["\']DES["\']|DESKeySpec',
     "HIGH", "DES Cipher (Broken)", "MSTG-CRYPTO-4",
     "DES has a 56-bit key and is broken. Replace with AES-256-GCM.", "CWE-326"),
]

WEBVIEW_PATTERNS = [
    ("js_enabled", r'setJavaScriptEnabled\(true\)',
     "MEDIUM", "JavaScript Enabled in WebView", "MSTG-PLATFORM-5",
     "If required, ensure the WebView only loads trusted origins and sanitises user input.", "CWE-749"),
    ("js_interface", r'addJavascriptInterface\(',
     "HIGH", "JavaScript Interface Exposed in WebView", "MSTG-PLATFORM-7",
     "Exposes Java methods to JavaScript. Annotate only required methods with @JavascriptInterface.", "CWE-749"),
    ("file_access", r'setAllowFileAccess\(true\)|setAllowUniversalAccessFromFileURLs\(true\)',
     "HIGH", "WebView File System Access Enabled", "MSTG-PLATFORM-6",
     "Disable file access unless explicitly required. Never enable universal file URL access.", "CWE-284"),
    ("load_url_input", r'loadUrl\([^)]*(?:getIntent|getExtra|getString)',
     "HIGH", "WebView loadUrl with External Input", "MSTG-PLATFORM-2",
     "Validate and whitelist URLs before passing to loadUrl to prevent arbitrary content loading.", "CWE-79"),
]

STORAGE_PATTERNS = [
    ("world_readable", r'MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE',
     "HIGH", "World-Readable / World-Writable File", "MSTG-STORAGE-2",
     "Remove these flags. Use private file mode (MODE_PRIVATE) or EncryptedFile.", "CWE-276"),
    ("external_storage", r'getExternalStorage|getExternalFilesDir',
     "MEDIUM", "Sensitive Data on External Storage", "MSTG-STORAGE-2",
     "External storage is world-readable on older Android. Use internal storage for sensitive data.", "CWE-312"),
    # require a sensitive string literal as the key argument — avoids matching SDK
    # code that merely holds a SharedPreferences field reference with no sensitive key
    ("shared_prefs_creds",
     r'(?:putString|putInt|putLong|putBoolean|putFloat)\s*\(\s*"([^"]*(?:password|passwd|token|secret|auth_token|api_key|credential)[^"]*)"',
     "MEDIUM", "Credentials in SharedPreferences", "MSTG-STORAGE-1",
     "SharedPreferences are readable by root and adb backup. Use EncryptedSharedPreferences.", "CWE-312"),
    ("log_sensitive", r'Log\.[dveiwf]\([^)]*(?:password|token|secret|key|auth)',
     "MEDIUM", "Sensitive Data in Logcat", "MSTG-STORAGE-3",
     "Remove or redact sensitive values from log statements before release.", "CWE-532"),
]

def _compile_code_patterns(patterns):
    return [(name, re.compile(regex, re.DOTALL), sev, title, masvs, rem, cwe)
            for name, regex, sev, title, masvs, rem, cwe in patterns]

CRYPTO_COMPILED   = _compile_code_patterns(CRYPTO_PATTERNS)
WEBVIEW_COMPILED  = _compile_code_patterns(WEBVIEW_PATTERNS)
STORAGE_COMPILED  = _compile_code_patterns(STORAGE_PATTERNS)


# ── MobSF integration ─────────────────────────────────────────────────────────

def _mobsf_api_key():
    """
    MobSF REST key = sha256(~/.MobSF/secret).
    Priority: MOBSF_API_KEY env → ~/.MobSF/secret file.
    """
    if os.environ.get("MOBSF_API_KEY"):
        return os.environ["MOBSF_API_KEY"]
    secret_file = Path.home() / ".MobSF" / "secret"
    if secret_file.exists():
        return sha256(secret_file.read_bytes().strip()).hexdigest()
    return None


def _mobsf_running(url):
    try:
        requests.get(url, timeout=3)
        return True
    except Exception:
        return False


def _mobsf_start(url):
    """Auto-start MobSF using MOBSF_HOME env var or common install paths."""
    candidates = [
        Path(os.environ.get("MOBSF_HOME", "")),
        Path.home() / ".local" / "share" / "MobSF",
        Path("/opt/MobSF"),
    ]
    mobsf_home = next((p for p in candidates if p.exists() and (p / "run.sh").exists()), None)
    if not mobsf_home:
        return False

    host_port = url.replace("http://", "").replace("https://", "")
    subprocess.Popen(
        ["bash", "run.sh", host_port],
        cwd=str(mobsf_home),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(20):
        time.sleep(2)
        if _mobsf_running(url):
            return True
    return False


def _mobsf_upload(apk_path, url, key):
    with open(apk_path, "rb") as f:
        r = requests.post(
            f"{url}/api/v1/upload",
            files={"file": (Path(apk_path).name, f, "application/octet-stream")},
            headers={"X-Mobsf-Api-Key": key},
            timeout=120,
        )
    r.raise_for_status()
    return r.json()


def _mobsf_scan(file_hash, file_name, scan_type, url, key):
    r = requests.post(
        f"{url}/api/v1/scan",
        data={"hash": file_hash, "file_name": file_name, "scan_type": scan_type, "re_scan": 0},
        headers={"X-Mobsf-Api-Key": key},
        timeout=300,
    )
    r.raise_for_status()
    return r.json()


def _mobsf_report(file_hash, url, key):
    r = requests.post(
        f"{url}/api/v1/report_json",
        data={"hash": file_hash},
        headers={"X-Mobsf-Api-Key": key},
        timeout=60,
    )
    r.raise_for_status()
    return r.json()


def _parse_mobsf_report(report):
    findings = []
    sev_map = {
        "critical": "CRITICAL", "high": "HIGH", "warning": "MEDIUM",
        "medium": "MEDIUM", "info": "LOW", "hotspot": "MEDIUM",
    }

    # Manifest findings
    manifest = report.get("manifest_analysis", {})
    for item in manifest.get("manifest_findings", []):
        sev = sev_map.get(item.get("severity", "").lower())
        if not sev:
            continue
        findings.append(Finding(
            title=item.get("title", "Manifest Issue"),
            severity=sev,
            category="mobsf",
            masvs=item.get("masvs", ""),
            cwe=item.get("cwe", ""),
            description=item.get("description", ""),
            remediation=item.get("remediation", ""),
            file="AndroidManifest.xml",
        ))

    # Code analysis findings
    for fid, data in report.get("code_analysis", {}).get("findings", {}).items():
        meta = data.get("metadata", {})
        sev = sev_map.get(meta.get("severity", "").lower())
        if not sev:
            continue
        files = list(data.get("files", {}).keys())
        findings.append(Finding(
            title=meta.get("title", fid),
            severity=sev,
            category="mobsf",
            masvs=meta.get("masvs", ""),
            cwe=meta.get("cwe", ""),
            description=meta.get("description", ""),
            file=files[0] if files else "",
            remediation="Refer to the MASVS control listed above for remediation guidance.",
        ))

    # Binary analysis
    for item in report.get("binary_analysis", []):
        sev = sev_map.get(item.get("severity", "").lower())
        if not sev:
            continue
        findings.append(Finding(
            title=item.get("title", "Binary Issue"),
            severity=sev,
            category="mobsf",
            masvs=item.get("masvs", ""),
            cwe=item.get("cwe", ""),
            description=item.get("description", ""),
        ))

    return findings


# ── Secret scanning ───────────────────────────────────────────────────────────

def _dex_strings(dex_bytes):
    return "\n".join(re.findall(r'[ -~]{8,}', dex_bytes.decode("latin-1", errors="replace")))


def _is_placeholder(value):
    quoted = re.search(r'["\']([^"\']{4,})["\']', value)
    secret = quoted.group(1) if quoted else value
    return bool(_PLACEHOLDER_RE.match(secret))


def _scan_text_for_secrets(content, source_label):
    findings = []
    seen = set()
    for pattern, regex in COMPILED_SECRETS:
        for match in regex.finditer(content):
            value = match.group(0)

            if pattern.name == "private_key":
                after  = content[match.end():match.end() + 200]
                before = content[max(0, match.start() - 50):match.start()]
                # footer within 200 chars = parser constant in code
                # value=" prefix = MIME type detector XML (e.g. Apache Tika tika-mimetypes.xml)
                if "-----END" in after or 'value="' in before:
                    continue

            if pattern.name in ("hardcoded_secret", "hardcoded_password", "hardcoded_auth"):
                if _is_placeholder(value):
                    continue

            key = (pattern.name, value[:80])
            if key in seen:
                continue
            seen.add(key)

            start = max(0, match.start() - 80)
            end = min(len(content), match.end() + 80)
            ctx = content[start:end].replace("\n", " ").strip()

            findings.append(Finding(
                title=pattern.title,
                severity=pattern.severity,
                category="secrets",
                masvs=pattern.masvs,
                cwe=pattern.cwe,
                description=f"Found in {source_label}",
                file=source_label,
                value=value[:150],
                context=ctx[:220],
                remediation=pattern.remediation,
            ))
    return findings


def scan_zip_secrets(zip_path):
    findings, seen_global = [], set()
    stats = {"text_files": 0, "dex_files": 0}
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                ext = Path(member.filename).suffix.lower()
                if ext in TEXT_EXTENSIONS and member.file_size <= MAX_TEXT_BYTES:
                    try:
                        content = zf.read(member.filename).decode("utf-8", errors="ignore")
                        for f in _scan_text_for_secrets(content, member.filename):
                            k = (f.title, f.value[:80])
                            if k not in seen_global:
                                seen_global.add(k)
                                findings.append(f)
                        stats["text_files"] += 1
                    except Exception:
                        continue
                elif re.match(r"classes\d*\.dex$", member.filename):
                    try:
                        strings = _dex_strings(zf.read(member.filename))
                        label = f"{member.filename} [strings]"
                        for f in _scan_text_for_secrets(strings, label):
                            k = (f.title, f.value[:80])
                            if k not in seen_global:
                                seen_global.add(k)
                                findings.append(f)
                        for f in _scan_entropy(strings, label, seen_global):
                            findings.append(f)
                        stats["dex_files"] += 1
                    except Exception:
                        continue
    except zipfile.BadZipFile:
        pass
    return findings, stats


# ── Manifest analysis ─────────────────────────────────────────────────────────

def analyse_manifest(apk_path, tmp_dir):
    """Decode with apktool and check AndroidManifest.xml + network_security_config.xml."""
    findings = []
    decode_dir = Path(tmp_dir) / "decoded"

    result = subprocess.run(
        ["apktool", "d", "-f", "-o", str(decode_dir), str(apk_path)],
        capture_output=True, text=True, timeout=90,
    )
    if result.returncode != 0:
        return findings, None

    manifest_path = decode_dir / "AndroidManifest.xml"
    if not manifest_path.exists():
        return findings, decode_dir

    content = manifest_path.read_text(errors="ignore")

    checks = [
        ('android:debuggable="true"', Finding(
            title="Debuggable Flag Enabled",
            severity="HIGH", category="manifest",
            masvs="MSTG-CODE-2", cwe="CWE-489",
            description="Allows attackers to attach a debugger, extract runtime data, and bypass security controls.",
            file="AndroidManifest.xml",
            remediation='Remove android:debuggable="true". Gradle sets it to false in release builds by default.',
        )),
        ('android:allowBackup="true"', Finding(
            title="ADB Backup Enabled",
            severity="MEDIUM", category="manifest",
            masvs="MSTG-STORAGE-8", cwe="CWE-312",
            description="Allows adb backup to extract the app data directory without root on debug-enabled devices.",
            file="AndroidManifest.xml",
            remediation='Set android:allowBackup="false" or use android:fullBackupContent to exclude sensitive files.',
        )),
        ('android:usesCleartextTraffic="true"', Finding(
            title="Cleartext HTTP Traffic Permitted",
            severity="HIGH", category="manifest",
            masvs="MSTG-NETWORK-2", cwe="CWE-319",
            description="Permits unencrypted HTTP connections — data is exposed to interception on any network.",
            file="AndroidManifest.xml",
            remediation="Remove this flag. Use HTTPS everywhere. Define a network_security_config.xml for exceptions.",
        )),
    ]
    for flag, finding in checks:
        if flag in content:
            findings.append(finding)

    # Exported components with no permission
    exported_re = re.compile(
        r'<(activity|service|receiver|provider)([^>]+android:exported="true"[^>]*)(?:/>|>)',
        re.DOTALL,
    )
    for match in exported_re.finditer(content):
        comp_type = match.group(1)
        attrs = match.group(2)
        if "android:permission=" not in attrs:
            name_match = re.search(r'android:name="([^"]+)"', attrs)
            name = name_match.group(1).split(".")[-1] if name_match else "unknown"
            findings.append(Finding(
                title=f"Exported {comp_type.capitalize()} Without Permission: {name}",
                severity="HIGH", category="manifest",
                masvs="MSTG-PLATFORM-1", cwe="CWE-926",
                description=f'android:{comp_type} "{name}" is exported with no permission guard — any installed app can invoke it.',
                file="AndroidManifest.xml",
                remediation=f'Add android:permission="..." to restrict access, or set android:exported="false" if external access is not needed.',
            ))

    # Network security config
    nsc_path = decode_dir / "res" / "xml" / "network_security_config.xml"
    if nsc_path.exists():
        nsc = nsc_path.read_text(errors="ignore")
        if "<trust-anchors>" in nsc and '"user"' in nsc:
            findings.append(Finding(
                title="User CA Certificates Trusted",
                severity="HIGH", category="network",
                masvs="MSTG-NETWORK-3", cwe="CWE-295",
                description="The network security config trusts user-installed CAs, enabling SSL interception with a custom certificate.",
                file="res/xml/network_security_config.xml",
                remediation="Remove user CA trust anchors from production builds. Implement certificate pinning for critical connections.",
            ))
        if 'cleartextTrafficPermitted="true"' in nsc:
            findings.append(Finding(
                title="Cleartext Traffic Permitted (network_security_config)",
                severity="MEDIUM", category="network",
                masvs="MSTG-NETWORK-2", cwe="CWE-319",
                description="network_security_config explicitly permits HTTP for one or more domains.",
                file="res/xml/network_security_config.xml",
                remediation="Migrate all endpoints to HTTPS and remove cleartextTrafficPermitted exceptions.",
            ))

    return findings, decode_dir


# ── Code pattern scanning ─────────────────────────────────────────────────────

# Paths that contain third-party library implementations, not app code.
# Crypto patterns fire on BouncyCastle implementing DES, Tink using ECB internally,
# Brotli using Random for decompression dictionaries, etc. — none of these are
# misuse by the app developer. Secret scanning still runs on all paths.
_LIBRARY_PREFIXES = (
    "org/bouncycastle/", "org/conscrypt/", "org/brotli/",
    "com/google/crypto/tink/", "com/google/android/gms/",
    "com/google/firebase/", "com/google/android/datatransport/",
    "org/chromium/", "io/flutter/", "io/sentry/",
    "com/facebook/", "com/squareup/okhttp/", "okhttp3/", "okio/",
    "androidx/", "android/support/",
    "kotlin/", "kotlinx/", "org/jetbrains/",
    "com/reactnative/", "com/reactnativecommunity/", "com/facebook/react/",
    "expo/modules/logbox/", "expo/modules/core/", "expo/modules/kotlin/",
)

def _is_library_path(rel_path):
    """Return True if the file belongs to a known third-party library."""
    p = rel_path.replace("\\", "/")
    # strip leading smali/ smali_classes2/ etc.
    for part in p.split("/"):
        if part.startswith("smali"):
            p = p[len(part):].lstrip("/")
            break
    return p.startswith(_LIBRARY_PREFIXES)


def scan_code_patterns(decode_dir):
    """Scan decompiled smali/Java/Kotlin for crypto, WebView, and storage issues."""
    findings, seen = [], set()
    if not decode_dir or not decode_dir.exists():
        return findings

    source_exts = {".smali", ".java", ".kt", ".xml", ".gradle", ".properties", ".json"}
    all_compiled = (
        [("crypto",   c) for c in CRYPTO_COMPILED] +
        [("webview",  c) for c in WEBVIEW_COMPILED] +
        [("storage",  c) for c in STORAGE_COMPILED]
    )

    for fpath in decode_dir.rglob("*"):
        if not fpath.is_file() or fpath.suffix.lower() not in source_exts:
            continue
        rel = str(fpath.relative_to(decode_dir))
        if _is_library_path(rel):
            continue
        try:
            content = fpath.read_text(errors="ignore")
        except Exception:
            continue

        for category, (name, regex, sev, title, masvs, rem, cwe) in all_compiled:
            for match in regex.finditer(content):
                value = match.group(0)[:100]
                k = (name, value[:60])
                if k in seen:
                    continue
                seen.add(k)

                rel = str(fpath.relative_to(decode_dir))
                start = max(0, match.start() - 60)
                end = min(len(content), match.end() + 60)
                ctx = content[start:end].replace("\n", " ").strip()

                findings.append(Finding(
                    title=title, severity=sev, category=category,
                    masvs=masvs, cwe=cwe,
                    description=f"Found in {rel}",
                    file=rel, value=value, context=ctx,
                    remediation=rem,
                ))

    return findings


# ── apkleaks ─────────────────────────────────────────────────────────────────

def run_apkleaks(apk_path, tmp_dir):
    out_file = Path(tmp_dir) / "apkleaks.json"
    try:
        subprocess.run(
            ["apkleaks", "-f", str(apk_path), "-o", str(out_file)],
            capture_output=True, text=True, timeout=90,
        )
        if out_file.exists():
            data = json.loads(out_file.read_text())
            return {k: v for k, v in data.items() if v}
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return {}


# ── Report generation ─────────────────────────────────────────────────────────

def _redact(value, keep=6):
    if len(value) <= keep + 4:
        return value
    return value[:keep] + "…" + value[-4:]


def _risk_score(findings):
    weights = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 4, "LOW": 1}
    return min(100, sum(weights.get(f.severity, 0) for f in findings))


def _risk_label(score):
    if score >= 60: return "🔴 CRITICAL RISK"
    if score >= 35: return "🟠 HIGH RISK"
    if score >= 15: return "🟡 MEDIUM RISK"
    return "🟢 LOW RISK"


CAT_LABELS = {
    "secrets": "Hardcoded Secrets",
    "manifest": "Manifest / Configuration",
    "crypto": "Cryptography",
    "webview": "WebView",
    "storage": "Data Storage",
    "network": "Network Security",
    "mobsf": "MobSF Static Analysis",
}


def generate_report(result, output_dir):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    findings = result.findings
    score = _risk_score(findings)
    by_sev = {s: [f for f in findings if f.severity == s]
              for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}
    by_cat = {}
    for f in findings:
        by_cat.setdefault(f.category, []).append(f)

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    total = len(findings)

    lines = [
        f"# APK Security Audit Report",
        f"",
        f"| | |",
        f"|---|---|",
        f"| **App** | {result.app_name or '—'} |",
        f"| **Package** | `{result.package_name or '—'}` |",
        f"| **Version** | {result.version or '—'} |",
        f"| **File** | `{result.file_name}` |",
        f"| **Scan date** | {now} |",
        f"| **Risk score** | **{score} / 100** — {_risk_label(score)} |",
        f"| **Total findings** | {total} ({len(by_sev['CRITICAL'])} critical · "
        f"{len(by_sev['HIGH'])} high · {len(by_sev['MEDIUM'])} medium · {len(by_sev['LOW'])} low) |",
        f"",
        f"---",
        f"",
        f"## Findings by Category",
        f"",
        f"| Category | Critical | High | Medium | Low |",
        f"|----------|:--------:|:----:|:------:|:---:|",
    ]

    for cat, label in CAT_LABELS.items():
        cat_f = by_cat.get(cat, [])
        if not cat_f:
            continue
        c = sum(1 for f in cat_f if f.severity == "CRITICAL")
        h = sum(1 for f in cat_f if f.severity == "HIGH")
        m = sum(1 for f in cat_f if f.severity == "MEDIUM")
        l = sum(1 for f in cat_f if f.severity == "LOW")
        lines.append(f"| {label} | {c or '—'} | {h or '—'} | {m or '—'} | {l or '—'} |")

    lines += ["", "---", ""]

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        sev_list = by_sev.get(sev, [])
        if not sev_list:
            continue
        lines += [f"## {SEVERITY_ICON[sev]} {sev} ({len(sev_list)})", ""]
        for f in sev_list:
            lines.append(f"### {f.title}")
            lines.append("")
            meta_parts = []
            if f.masvs:
                meta_parts.append(f"**MASVS:** `{f.masvs}`")
            if f.cwe:
                meta_parts.append(f"**CWE:** `{f.cwe}`")
            meta_parts.append(f"**Category:** {CAT_LABELS.get(f.category, f.category)}")
            if meta_parts:
                lines.append("  ".join(meta_parts))
                lines.append("")
            if f.description:
                lines.append(f"**Issue:** {f.description}")
                lines.append("")
            if f.value:
                lines.append(f"**Value:** `{_redact(f.value)}`")
            if f.file:
                lines.append(f"**Location:** `{f.file}`")
            if f.context and len(f.context) > len(f.value or "") + 10:
                lines.append(f"**Context:** `{f.context[:200]}`")
            if f.remediation:
                lines += ["", f"> **Fix:** {f.remediation}"]
            lines += ["", "---", ""]

    # MobSF score
    if result.mobsf_score:
        lines += [f"## MobSF Security Score", "", f"**{result.mobsf_score} / 100**", ""]

    # apkleaks hits
    leaks = result.scan_stats.get("apkleaks", {})
    if leaks:
        lines += [
            "## apkleaks Supplementary Findings",
            "",
            "<details><summary>Expand apkleaks output</summary>",
            "",
        ]
        for k, v in list(leaks.items())[:20]:
            lines.append(f"- **{k}**: {', '.join(str(x) for x in v[:3])}")
        lines += ["", "</details>", ""]

    if result.errors:
        lines += ["## Scan Warnings", ""]
        for e in result.errors:
            lines.append(f"- {e}")
        lines.append("")

    lines += [
        "---",
        "",
        "## Methodology",
        "",
        "| Component | Coverage |",
        "|-----------|----------|",
        "| **Secret scanner** | 20+ patterns: AWS · Stripe · Firebase · OpenAI · GitHub · Slack · JWT · private keys |",
        "| **MobSF** | Manifest flags · exported components · binary checks · tracker detection |",
        "| **apkleaks** | Supplementary regex patterns for endpoints, keys, and sensitive strings |",
        "| **Manifest parser** | Dangerous flags · exported components · network_security_config |",
        "| **Code analysis** | Crypto misuse · WebView misconfig · insecure data storage |",
        "",
        "All findings are mapped to [OWASP MASVS 2.0](https://mas.owasp.org/MASVS/) controls.",
        "Secret values are partially redacted in this report.",
        "",
        "---",
        "",
        f"*Generated by [apk-audit](https://github.com/YOUR_USERNAME/apk-audit) v{VERSION}*",
    ]

    report_path = out / "report.md"
    report_path.write_text("\n".join(lines))

    json_data = {
        "tool": "apk-audit",
        "version": VERSION,
        "scan_date": datetime.now().isoformat(),
        "app": {
            "name": result.app_name,
            "package": result.package_name,
            "version": result.version,
            "file": result.file_name,
        },
        "risk_score": score,
        "summary": {s.lower(): len(by_sev[s]) for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
        "findings": [
            {
                "title": f.title, "severity": f.severity, "category": f.category,
                "masvs": f.masvs, "cwe": f.cwe, "description": f.description,
                "file": f.file, "value": f.value, "context": f.context,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }
    json_path = out / "report.json"
    json_path.write_text(json.dumps(json_data, indent=2))

    return report_path, json_path


# ── Main ──────────────────────────────────────────────────────────────────────

def _step(n, total, label):
    print(f"\n[{n}/{total}] {label}")


def _extract_base_apk(xapk_path, tmp_dir):
    """Pull the largest inner APK from an XAPK bundle (that's the base APK)."""
    try:
        with zipfile.ZipFile(xapk_path) as outer:
            apks = [(n, outer.getinfo(n).file_size)
                    for n in outer.namelist() if n.endswith(".apk")]
            if not apks:
                return None
            # try manifest.json for explicit package_name, otherwise take largest
            pkg = None
            if "manifest.json" in outer.namelist():
                try:
                    pkg = json.loads(outer.read("manifest.json"))["package_name"]
                except Exception:
                    pass
            base = next((n for n, _ in apks if pkg and Path(n).stem == pkg),
                        max(apks, key=lambda x: x[1])[0])
            dest = Path(tmp_dir) / Path(base).name
            dest.write_bytes(outer.read(base))
            return dest
    except Exception:
        return None


def main():
    args = parse_args()
    target = Path(args.target)

    if not target.exists():
        print(f"[!] File not found: {target}")
        sys.exit(1)

    file_type = target.suffix.lower().lstrip(".")
    if f".{file_type}" not in SUPPORTED:
        print(f"[!] Unsupported format: {target.suffix}  (supported: apk, xapk, aab)")
        sys.exit(1)

    if args.output:
        output_dir = Path(args.output)
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        output_dir = target.parent / f"apk-audit-{target.stem}-{stamp}"

    result = AuditResult(file_name=target.name, file_type=file_type)
    TOTAL = 5

    print(f"\n{'='*64}")
    print(f"  apk-audit v{VERSION}")
    print(f"  Target  : {target.name}")
    print(f"  Output  : {output_dir}")
    print(f"{'='*64}")

    with tempfile.TemporaryDirectory(prefix="apk_audit_") as tmp:

        # ── Step 1: MobSF ──────────────────────────────────────────────────
        _step(1, TOTAL, "MobSF static analysis")
        use_mobsf = not args.no_mobsf
        mobsf_url = args.mobsf_url or MOBSF_DEFAULT_URL

        if use_mobsf:
            api_key = args.mobsf_key or _mobsf_api_key()
            if not api_key:
                print("  [!] MobSF API key not found.")
                print("      Set MOBSF_API_KEY in your environment, or start MobSF once to")
                print("      auto-generate ~/.MobSF/secret. Skipping MobSF.")
                use_mobsf = False

        if use_mobsf:
            if not _mobsf_running(mobsf_url):
                print(f"  MobSF not running — attempting auto-start...")
                if not _mobsf_start(mobsf_url):
                    print(f"  [!] Could not start MobSF. Set MOBSF_HOME or use --no-mobsf")
                    use_mobsf = False

        if use_mobsf:
            try:
                print(f"  Uploading {target.name}...")
                upload = _mobsf_upload(target, mobsf_url, api_key)
                file_hash = upload["hash"]
                scan_type = upload.get("scan_type", file_type)

                print(f"  Scanning (30–90s)...")
                _mobsf_scan(file_hash, target.name, scan_type, mobsf_url, api_key)

                report = _mobsf_report(file_hash, mobsf_url, api_key)
                result.app_name     = report.get("app_name", "")
                result.package_name = report.get("package_name", "")
                result.version      = report.get("version_name", "")
                result.mobsf_score  = str(report.get("appsec", {}).get("security_score", ""))

                mobsf_findings = _parse_mobsf_report(report)
                result.findings.extend(mobsf_findings)
                print(f"  ✓ {len(mobsf_findings)} findings from MobSF")

            except Exception as e:
                msg = f"MobSF error: {e}"
                print(f"  [!] {msg}")
                result.errors.append(msg)
        else:
            print("  Skipped.")

        # ── Step 2: Secret scan ────────────────────────────────────────────
        _step(2, TOTAL, "Secret and credential scan")

        if file_type == "xapk":
            secret_findings, stats = [], {"text_files": 0, "dex_files": 0}
            try:
                with zipfile.ZipFile(target) as outer:
                    for inner_name in [n for n in outer.namelist() if n.endswith(".apk")]:
                        inner_path = Path(tmp) / Path(inner_name).name
                        inner_path.write_bytes(outer.read(inner_name))
                        f, s = scan_zip_secrets(inner_path)
                        secret_findings.extend(f)
                        stats["text_files"] += s["text_files"]
                        stats["dex_files"]  += s["dex_files"]
            except Exception as e:
                result.errors.append(f"XAPK extraction error: {e}")
        else:
            secret_findings, stats = scan_zip_secrets(target)

        result.findings.extend(secret_findings)
        print(f"  ✓ {len(secret_findings)} secrets found  "
              f"({stats['text_files']} text files, {stats['dex_files']} DEX)")

        # ── Step 3: Manifest + code analysis ──────────────────────────────
        _step(3, TOTAL, "Manifest and code analysis (apktool)")

        if file_type == "aab":
            print("  Manifest decode skipped — AAB is not directly installable.")
            decode_dir = None
            manifest_findings = []
        else:
            scan_target = target
            if file_type == "xapk":
                base = _extract_base_apk(target, tmp)
                if base:
                    scan_target = base

            manifest_findings, decode_dir = analyse_manifest(scan_target, tmp)
            result.findings.extend(manifest_findings)
            print(f"  ✓ {len(manifest_findings)} manifest findings")

            if decode_dir:
                code_findings = scan_code_patterns(decode_dir)
                result.findings.extend(code_findings)
                print(f"  ✓ {len(code_findings)} code pattern findings (crypto · WebView · storage)")

        # ── Step 4: apkleaks ──────────────────────────────────────────────
        _step(4, TOTAL, "apkleaks supplementary scan")

        if not args.no_apkleaks:
            leak_target = (scan_target if file_type != "aab"
                           else target)
            leaks = run_apkleaks(leak_target, tmp)
            result.scan_stats["apkleaks"] = leaks
            hit_count = sum(len(v) for v in leaks.values())
            print(f"  ✓ {hit_count} hits across {len(leaks)} pattern categories")
        else:
            print("  Skipped (--no-apkleaks).")

        # ── Step 5: Report ────────────────────────────────────────────────
        _step(5, TOTAL, "Generating report")

        # Deduplicate and sort by severity
        seen_keys = set()
        unique = []
        for f in result.findings:
            k = (f.title, f.file, (f.value or "")[:40])
            if k not in seen_keys:
                seen_keys.add(k)
                unique.append(f)
        result.findings = sorted(unique, key=lambda f: -SEVERITY_RANK.get(f.severity, 0))

        # Apply minimum severity filter
        min_rank = SEVERITY_RANK.get(args.min_severity, 2)
        result.findings = [f for f in result.findings if SEVERITY_RANK.get(f.severity, 0) >= min_rank]

        report_path, json_path = generate_report(result, output_dir)
        print(f"  ✓ Done")

    # ── Summary ───────────────────────────────────────────────────────────
    by_sev = {s: sum(1 for f in result.findings if f.severity == s)
              for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
    score = _risk_score(result.findings)

    print(f"\n{'='*64}")
    print(f"  Risk score  : {score}/100 — {_risk_label(score)}")
    print(f"  {SEVERITY_ICON['CRITICAL']} CRITICAL : {by_sev['CRITICAL']}")
    print(f"  {SEVERITY_ICON['HIGH']} HIGH     : {by_sev['HIGH']}")
    print(f"  {SEVERITY_ICON['MEDIUM']} MEDIUM   : {by_sev['MEDIUM']}")
    print(f"  {SEVERITY_ICON['LOW']} LOW      : {by_sev['LOW']}")
    print(f"{'='*64}")
    print(f"\n  Report  → {report_path}")
    print(f"  JSON    → {json_path}\n")

    return 0 if score < 35 else 1


def parse_args():
    p = argparse.ArgumentParser(
        description="apk-audit — Automated Android APK security auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("target",
        help="APK / XAPK / AAB file to audit")
    p.add_argument("--output", "-o", metavar="DIR",
        help="Output directory (default: ./apk-audit-<name>-<timestamp>/)")
    p.add_argument("--no-mobsf", action="store_true",
        help="Skip MobSF scan")
    p.add_argument("--no-apkleaks", action="store_true",
        help="Skip apkleaks scan")
    p.add_argument("--mobsf-url", metavar="URL", default=None,
        help=f"MobSF URL (default: {MOBSF_DEFAULT_URL})")
    p.add_argument("--mobsf-key", metavar="KEY", default=None,
        help="MobSF API key (default: $MOBSF_API_KEY or ~/.MobSF/secret)")
    p.add_argument("--min-severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="MEDIUM",
        help="Minimum severity to include in report (default: MEDIUM)")
    p.add_argument("--version", action="version", version=f"apk-audit {VERSION}")
    return p.parse_args()


if __name__ == "__main__":
    sys.exit(main())
