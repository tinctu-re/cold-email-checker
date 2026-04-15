A single-file Python script that checks SPF, DKIM, and DMARC DNS records for any sending domain and tells you exactly what's broken — with plain-English fix instructions.

```
$ python check_email_infra.py yourdomain.com

  ✅  SPF     PASS     Valid SPF record · 3 DNS lookups · ends with ~all
  ✅  DKIM    PASS     Selector 'google' found — valid DKIM record
  ⚠️   DMARC   WARN     p=none — monitoring mode only, no enforcement

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Grade: B   ·   1 issue found
```

## Why this exists

SPF, DKIM, and DMARC are the three DNS records Gmail, Yahoo, and Microsoft now require for reliable delivery. When they're missing or misconfigured, your cold emails don't land in spam — they don't arrive at all. This tool audits all three in under 10 seconds.

## Requirements

- Python 3.10+
- [dnspython](https://www.dnspython.org/) — the one dependency (`pip` comes bundled with Python)

### Installing Python

**macOS** (recommended: Homebrew)

```bash
# Install Homebrew if you don't have it
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install Python
brew install python
```

**Windows**

Download the installer from [python.org/downloads](https://www.python.org/downloads/) and run it. Check "Add Python to PATH" during installation.

**Linux (Ubuntu/Debian)**

```bash
sudo apt update && sudo apt install python3 python3-pip
```

Verify it's installed:

```bash
python3 --version
```

### Installing the dependency

**macOS (Homebrew Python)** — Homebrew protects its Python from system-wide package installs. Use a virtual environment instead:

```bash
python3 -m venv venv
source venv/bin/activate
pip install dnspython
```

You'll need to run `source venv/bin/activate` again each time you open a new terminal window before using the script.

**Windows / Linux / python.org installer**

```bash
pip install dnspython
# or, if that gives "command not found":
pip3 install dnspython
```

> If you're on Linux and get a similar "externally managed" error, the virtual environment approach above works the same way.

## Usage

> **macOS users:** if you used a virtual environment to install, activate it first:
>
> ```bash
> source venv/bin/activate
> ```

```bash
# Check a single domain
python check_email_infra.py yourdomain.com

# Check multiple domains at once
python check_email_infra.py domain1.com domain2.com domain3.com

# Use a custom DKIM selector (if auto-detection misses yours)
python check_email_infra.py yourdomain.com --dkim-selector s1

# Output as JSON (for scripts and CI)
python check_email_infra.py yourdomain.com --json

# Only print warnings and failures — skip passing checks
python check_email_infra.py yourdomain.com --quiet
```

## Options

| Flag                       | Description                                    |
| -------------------------- | ---------------------------------------------- |
| `--dkim-selector SELECTOR` | DKIM selector to use instead of auto-detection |
| `--json`                   | Output results as JSON                         |
| `--quiet` / `-q`           | Only print warnings and failures               |
| `--version`                | Print version and exit                         |

## Exit codes

Designed for CI integration:

| Code | Meaning                     |
| ---- | --------------------------- |
| `0`  | All checks pass             |
| `1`  | Warnings only (no failures) |
| `2`  | One or more failures        |

```yaml
# Example: GitHub Actions
- name: Check email infrastructure
  run: python check_email_infra.py yourdomain.com
  # Step fails (exit 2) if any check fails
```

## What it checks

### SPF — Sender Policy Framework

A DNS TXT record at your root domain that tells receiving servers which IP addresses are authorised to send email on your behalf.

- Record exists and is valid
- Only one SPF record (multiple records cause immediate auth failure)
- DNS lookup count is under 10 (RFC 7208 limit) — warns at 8+, fails at 10+
- `all` qualifier is present and not set to `+all` or `?all`

### DKIM — DomainKeys Identified Mail

A DNS TXT record that holds the public key used to verify email signatures.

- Auto-detects 16 common selectors: `google`, `mail`, `k1`, `s1`, `s2`, `selector1`, `selector2`, `default`, `dkim`, `email`, `mandrill`, `mailjet`, `smtp`, `postmaster`, `mx`
- Pass `--dkim-selector` for custom or provider-specific selectors
- Validates key is present (non-empty `p=` tag)
- Estimates key length — warns on 1024-bit, fails on anything shorter

> **Finding your selector:** In Gmail, open any sent email → three dots → Show original → find `DKIM-Signature: s=YOUR_SELECTOR`.

### DMARC — Message Authentication, Reporting and Conformance

A DNS TXT record at `_dmarc.yourdomain.com` that tells receiving servers what to do when SPF or DKIM fails.

| Policy                       | Status | Meaning                                           |
| ---------------------------- | ------ | ------------------------------------------------- |
| `p=quarantine` or `p=reject` | PASS   | Failing mail is handled — quarantined or rejected |
| `p=none`                     | WARN   | Monitoring mode only, no enforcement              |
| No record                    | FAIL   | No policy set                                     |

## Grading

| Grade | Meaning                                                      |
| ----- | ------------------------------------------------------------ |
| A     | All three checks pass                                        |
| B     | No failures, but warnings worth addressing                   |
| C     | One check failing — emails likely landing in spam for some recipients |
| F     | Two or more checks failing — emails likely being rejected or silently dropped |

## JSON output

```bash
python check_email_infra.py yourdomain.com --json
```

```json
{
  "domain": "yourdomain.com",
  "checked_at": "2025-06-01T10:30:00+00:00",
  "grade": "B",
  "checks": {
    "spf":   { "status": "PASS", "summary": "...", "record": "v=spf1 ...", "fix": null },
    "dkim":  { "status": "PASS", "summary": "...", "selector": "google", "record": "...", "fix": null },
    "dmarc": { "status": "WARN", "summary": "p=none — monitoring mode only", "policy": "none", "record": "...", "fix": "..." }
  },
  "issues": ["dmarc"]
}
```

## License

MIT — single file, no build step, no API key, no signup. Fork it, embed it, use it in CI.

---

*Powered by [Tincture](https://tinctu.re/tools/cold-email-checker)*
