# vt_ioc_query.py

> **DFIR · VirusTotal IOC Enrichment Tool**  
> Bulk-query IPs, domains, URLs, and file hashes against the VirusTotal v3 API and export enriched results to per-type CSV files.

---

## Table of Contents

1. [Overview](#overview)
2. [Requirements](#requirements)
3. [Installation](#installation)
4. [Configuration](#configuration)
5. [Usage](#usage)
6. [Arguments Reference](#arguments-reference)
7. [Input Format](#input-format)
8. [Output Format](#output-format)
9. [IOC Classification Logic](#ioc-classification-logic)
10. [IP Address Filtering](#ip-address-filtering)
11. [Hash Verdict: Microsoft-Signed Override](#hash-verdict-microsoft-signed-override)
12. [Rate Limiting](#rate-limiting)
13. [Complexity Analysis](#complexity-analysis)
14. [Troubleshooting](#troubleshooting)

---

## Overview

`vt_ioc_query.py` is a command-line enrichment script designed for DFIR (Digital Forensics and Incident Response) workflows. Given a list of indicators of compromise (IOCs), the script will:

- **Classify** each IOC into one of four types: IP, Domain, URL, or Hash (MD5 / SHA-1 / SHA-256 / SHA-512)
- **Skip** non-routable IP addresses (private, loopback, link-local, multicast, reserved) automatically — no VT quota is wasted on them
- **Override** the hash verdict to `Good` when the binary carries a valid Microsoft signature, regardless of vendor detections (see [Hash Verdict: Microsoft-Signed Override](#hash-verdict-microsoft-signed-override))
- **Deduplicate** all IOCs before querying — each unique indicator is queried exactly once
- **Query** the VirusTotal v3 API concurrently using a configurable thread pool
- **Export** results to separate CSV files per IOC type

---

## Requirements

| Requirement | Version |
|---|---|
| Python | 3.10 or later |
| `requests` | Any recent version |
| VirusTotal API key | Free or paid tier |

All other dependencies (`argparse`, `csv`, `ipaddress`, `base64`, `re`, `dataclasses`, `concurrent.futures`) are part of the Python standard library.

---

## Installation

```bash
# 1. Clone or download the script
git clone <your-repo-url>
cd <repo-directory>

# 2. Install the only third-party dependency
pip install requests
```

No virtual environment is strictly required, but one is recommended for clean dependency management:

```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install requests
```

---

## Configuration

The script reads your VirusTotal API key from the environment variable `VT_API_KEY`. The key is **never** passed as a command-line argument to avoid exposure in shell history or process listings.

```bash
export VT_API_KEY='your_virustotal_api_key_here'
```

To make this permanent, add the line to your shell profile (`~/.bashrc`, `~/.zshrc`, etc.).

To verify the variable is set:

```bash
echo $VT_API_KEY
```

---

## Usage

```
python vt_ioc_query.py (-i IOC [IOC ...] | -f FILE) [-o DIR] [-w N]
```

### Examples

**Single IOC:**
```bash
python vt_ioc_query.py -i 8.8.8.8
```

**Multiple mixed IOCs inline:**
```bash
python vt_ioc_query.py \
    -i 8.8.8.8 \
       evil.example.com \
       "https://malware.ru/payload.exe" \
       d41d8cd98f00b204e9800998ecf8427e \
    -o ./results
```

**IOC list from a file:**
```bash
python vt_ioc_query.py -f iocs.txt -o ./results
```

**Free-tier safe (throttled to 1 worker):**
```bash
python vt_ioc_query.py -f iocs.txt -w 1 -o ./results
```

---

## Arguments Reference

| Argument | Short | Required | Default | Description |
|---|---|---|---|---|
| `--ioc` | `-i` | Yes\* | — | One or more IOC values (space-separated). Mutually exclusive with `--file`. |
| `--file` | `-f` | Yes\* | — | Path to a file containing one IOC per line. Mutually exclusive with `--ioc`. |
| `--output` | `-o` | No | `./vt_results` | Output directory for CSV files. Created automatically if it does not exist. |
| `--workers` | `-w` | No | `10` | Number of concurrent query threads. See [Rate Limiting](#rate-limiting). |

\* Either `--ioc` or `--file` must be provided, but not both.

---

## Input Format

### Inline (`-i`)

Pass one or more IOCs as space-separated values. Quote any value that contains spaces or special shell characters (e.g. URLs):

```bash
python vt_ioc_query.py -i 8.8.8.8 google.com "https://bad.site/path?q=1"
```

### File (`-f`)

Plain text file, one IOC per line.

- Blank lines are ignored.
- Lines beginning with `#` are treated as comments and ignored.
- Mixed IOC types in a single file are fully supported.

**Example `iocs.txt`:**
```
# === Suspicious IPs from SIEM alert 2024-11-01 ===
203.0.113.42
198.51.100.7

# === Domains from phishing campaign ===
login-secure-update.com
paypal-verify.ru

# === URLs from email attachment sandbox ===
https://cdn.evil.example/dropper.exe

# === Malware hashes ===
d41d8cd98f00b204e9800998ecf8427e
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# === Private IPs below will be auto-skipped ===
192.168.1.1
10.0.0.1
```

---

## Output Format

On completion, up to four CSV files are written to the output directory. A file is only created if at least one IOC of that type was queried.

```
./vt_results/
├── ip_results.csv
├── domain_results.csv
├── url_results.csv
└── hash_results.csv
```

### `ip_results.csv`

| Column | Description |
|---|---|
| `ioc` | The queried IP address |
| `vt_verdict` | `Good` if no vendors flagged it as malicious; `Bad` otherwise |
| `vt_asn` | Autonomous System Number (e.g. `15169`) |
| `vt_asl` | Autonomous System Label / owner name (e.g. `GOOGLE`) |
| `vt_country` | ISO 3166-1 alpha-2 country code (e.g. `US`) |
| `vt_bad_file_count` | Count of communicating files + referrer files with at least one malicious detection |
| `error` | Non-empty if the API call failed (e.g. `HTTP 404`, `HTTP 429`) |

### `domain_results.csv`

| Column | Description |
|---|---|
| `ioc` | The queried domain |
| `vt_verdict` | `Good` / `Bad` |
| `vt_malicious_count` | Number of vendors that flagged the domain as malicious |
| `vt_suspicious_count` | Number of vendors that flagged the domain as suspicious |
| `vt_categories` | Comma-separated list of categories assigned by VT partners |
| `vt_registrar` | Domain registrar name |
| `vt_creation_date` | Domain creation date (UTC, `YYYY-MM-DD`) |
| `error` | Non-empty if the API call failed |

### `url_results.csv`

| Column | Description |
|---|---|
| `ioc` | The queried URL |
| `vt_verdict` | `Good` / `Bad` |
| `vt_malicious_count` | Number of vendors that flagged the URL as malicious |
| `vt_suspicious_count` | Number of vendors that flagged the URL as suspicious |
| `vt_final_url` | The final URL after any redirects |
| `vt_title` | Page title of the scanned URL |
| `error` | Non-empty if the API call failed |

### `hash_results.csv`

| Column | Description |
|---|---|
| `ioc` | The submitted hash (MD5 / SHA-1 / SHA-256 / SHA-512) |
| `vt_verdict` | Final verdict, `Good` / `Bad`. `Good` if the file is validly signed by Microsoft (override), otherwise `Bad` if any vendor flagged it malicious, else `Good` |
| `vt_vendor_verdict` | Raw vendor-based verdict *before* the Microsoft-signed override (`Bad` if any vendor flagged it malicious) |
| `vt_ms_signed` | `Yes` if the override conditions were met, otherwise `No` |
| `vt_signature_status` | VT's signature verification result (e.g. `Signed`, `Unsigned`, or an invalid-signature message); `N/A` if VT returned no signature data |
| `vt_signer` | Leaf signer name from the certificate chain (e.g. `Microsoft Corporation`); `N/A` if none |
| `vt_malicious_count` | Number of AV engines that detected the file as malicious (raw count, never altered by the override) |
| `vt_name` | Most meaningful file name seen by VT |
| `vt_type_description` | File type description (e.g. `PE32 executable`) |
| `vt_size_bytes` | File size in bytes |
| `vt_first_seen` | Date the file was first submitted to VT (UTC, `YYYY-MM-DD`) |
| `vt_sha256` | SHA-256 of the file (useful when the input was an MD5 or SHA-1) |
| `error` | Non-empty if the API call failed |

> **N/A** is used in any field where the VirusTotal API returned no data.

---

## IOC Classification Logic

Each IOC is tested against the following checks in priority order. The first match wins.

```
Input string
    │
    ├─► Hex string of length 32 / 40 / 64 / 128?  →  HASH  (MD5/SHA-1/SHA-256/SHA-512)
    │
    ├─► Starts with http:// or https://?           →  URL
    │
    ├─► Valid IP address (ipaddress.ip_address)?
    │       ├─► Non-public (private / loopback /
    │       │   link-local / multicast /
    │       │   reserved / unspecified)?            →  SKIP
    │       └─► Public                              →  IP
    │
    ├─► Matches domain regex?                       →  DOMAIN
    │
    └─► None of the above                           →  SKIP  (logged, not queried)
```

Supported hash lengths:

| Algorithm | Hex length |
|---|---|
| MD5 | 32 |
| SHA-1 | 40 |
| SHA-256 | 64 |
| SHA-512 | 128 |

---

## IP Address Filtering

The script uses Python's built-in `ipaddress` module to identify and skip any IP address that is not publicly routable. The following address categories are **skipped automatically**:

| Category | Examples |
|---|---|
| Private (RFC 1918) | `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x` |
| Loopback | `127.0.0.1`, `::1` |
| Link-local | `169.254.x.x`, `fe80::/10` |
| Multicast | `224.0.0.0/4`, `ff00::/8` |
| Reserved | `240.0.0.0/4` and other IANA-reserved blocks |
| Unspecified | `0.0.0.0`, `::` |

Skipped IOCs are reported in the console summary but do not consume any API quota.

---

## Hash Verdict: Microsoft-Signed Override

For hashes, vendor detections are ignored and the verdict is forced to `Good` when VirusTotal reports the file as signed by Microsoft. Both conditions must hold:

1. `signature_info.verified` is exactly `Signed` (a valid signature). Unsigned, invalid, expired, or revoked signatures never qualify.
2. The **leaf** signer (the first entry of VT's `;`-separated signer chain) exactly matches an entry in the allowlist `MS_SIGNER_ALLOWLIST` (case-insensitive):
   - `Microsoft Corporation`
   - `Microsoft Windows`
   - `Microsoft Windows Publisher`
   - `Microsoft Windows Hardware Compatibility Publisher`
   - `Microsoft Windows Early Launch Anti-malware Publisher`

Matching is exact on the leaf rather than a substring search on the whole chain, so look-alike names (e.g. `Microsoft Updates Ltd`) and files where Microsoft only appears as an intermediate or root CA do **not** trigger the override.

### Audit trail

The override never destroys the original data. For every hash, the CSV keeps:

| Column | Purpose |
|---|---|
| `vt_vendor_verdict` | What the verdict would have been without the override |
| `vt_malicious_count` | Raw vendor detection count |
| `vt_ms_signed` | Whether the override fired (`Yes` / `No`) |
| `vt_signature_status`, `vt_signer` | The signature evidence the decision was based on |

To list every verdict the override changed:

```bash
awk -F, 'NR>1 && $2=="Good" && $3=="Bad"' vt_results/hash_results.csv
```

### Caveats

- **Signed by Microsoft does not mean harmless in context.** Legitimate Microsoft-signed binaries (LOLBins such as `certutil.exe`, `mshta.exe`, `rundll32.exe`, `msbuild.exe`) are routinely abused, and signed binaries are common targets for DLL sideloading. A `Good` verdict here means "authentic Microsoft file", not "benign behaviour". Use `vt_vendor_verdict` and your own telemetry when triaging.
- The decision relies on the signature data VirusTotal has parsed. A hash VT has never seen returns `HTTP 404`, and no override is applied.
- To widen or narrow what counts as Microsoft, edit `MS_SIGNER_ALLOWLIST` near the top of `vt_ioc_query.py`.

---

## Rate Limiting

VirusTotal enforces different rate limits depending on your subscription tier:

| Tier | Requests / minute | Recommended `-w` |
|---|---|---|
| Free | 4 | `1` |
| Premium (entry) | ~60–500 | `10` (default) |
| Enterprise | Higher | Increase as needed |

If you hit the rate limit, VT returns `HTTP 429`. This is captured in the `error` column of the relevant CSV row. Re-run the script with only the affected IOCs and a lower `-w` value.

```bash
# Safe setting for free-tier accounts
python vt_ioc_query.py -f iocs.txt -w 1
```

---

## Complexity Analysis

Let **n** = number of unique IOCs after deduplication, **k** = number of worker threads (`-w`), **p** = relationship pages fetched per IP (currently fixed at 1, meaning up to 3 HTTP calls per IP address).

| Phase | Time Complexity (wall-clock) | Space Complexity |
|---|---|---|
| IOC loading & classification | O(n) | O(n) |
| Deduplication | O(n) | O(n) |
| VirusTotal API queries | **O(n·p / k)** | O(n) |
| CSV serialisation | O(n) | O(n) |
| **Overall** | **O(n / k)** | **O(n)** |

The dominant cost is always network I/O. CPU usage is negligible. Increasing `-w` reduces wall-clock time proportionally up to the point where VT's rate limit becomes the bottleneck.

---

## Troubleshooting

**`VT_API_KEY environment variable is not set`**  
→ Run `export VT_API_KEY='<your_key>'` in the same shell session before invoking the script.

**`HTTP 404` in the `error` column**  
→ The IOC has never been seen by VirusTotal. This is not an error with the script.

**`HTTP 429` in the `error` column**  
→ You have exceeded your API rate limit. Reduce workers with `-w 1` and re-run.

**`HTTP 401` in the `error` column**  
→ The API key is invalid or has been revoked. Verify your key in the [VirusTotal dashboard](https://www.virustotal.com/).

**A hash shows `vt_verdict` = `Good` but `vt_malicious_count` > 0**  
→ Expected when `vt_ms_signed` is `Yes`: the Microsoft-signed override replaced the vendor verdict. The original is preserved in `vt_vendor_verdict`.

**A Microsoft binary was not overridden to `Good`**  
→ Check `vt_signature_status` and `vt_signer`. The override needs `Signed` status and an exact leaf-signer match against `MS_SIGNER_ALLOWLIST`. If the leaf signer is a legitimate Microsoft name that is missing from the allowlist, add it.

**All IOCs are skipped**  
→ Check that your input file is not using Windows line endings or a BOM. The file must be plain UTF-8 text, one IOC per line.

**A domain is being classified as `SKIP`**  
→ The domain may contain characters outside the supported regex (e.g. internationalised domain names using Punycode). Convert the IDN to its ASCII-compatible encoding (`xn--...`) before passing it as input.
