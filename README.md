# apk-audit

Quick static security audit for Android APKs. Drop in an APK, get a report. No browser, no manual steps.

I use this at the start of mobile pentests and bug bounty work to get a fast read on an app before going deeper with dynamic analysis.

## What it does

- Runs MobSF static analysis (auto-starts it if you have `MOBSF_HOME` set)
- Scans for hardcoded secrets — API keys, tokens, private keys, Firebase config, AWS credentials
- Checks the manifest for exported components, cleartext traffic, debug flags
- Looks for crypto misuse (DES, ECB mode, weak RNG), WebView risks, insecure storage
- Runs apkleaks on top if installed
- Produces a `report.md` mapped to OWASP MASVS 2.0 controls + a `report.json`

## Usage

```bash
python3 apk-audit.py target.apk
python3 apk-audit.py target.xapk --output ./reports/
python3 apk-audit.py target.apk --no-mobsf
python3 apk-audit.py target.apk --min-severity HIGH
```

## Requirements

```bash
pip install requests
pip install apkleaks   # optional

# apktool — https://apktool.org/docs/install/
# MobSF   — https://github.com/MobSF/Mobile-Security-Framework-MobSF (optional)
```

## MobSF setup

If `MOBSF_HOME` is set, the script starts and stops MobSF automatically — no browser needed.

```bash
export MOBSF_HOME="/path/to/MobSF"
export MOBSF_URL="http://127.0.0.1:8001"   # default
export MOBSF_API_KEY="..."                  # auto-read from ~/.MobSF/secret if not set
```

Without MobSF, it still runs apktool + secret scanning + manifest checks — useful for quick triage.

## License

MIT
