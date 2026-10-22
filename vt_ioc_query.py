#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║              DFIR – VirusTotal IOC Enrichment Script                        ║
║   Supported IOC types: IPv4/IPv6 (public only), Domain, URL, Hash           ║
║   Output:  Per-type CSV files in the specified output directory              ║
║                                                                              ║
║   Required env var:  export VT_API_KEY='<your_virustotal_api_key>'          ║
╚══════════════════════════════════════════════════════════════════════════════╝

Big-O Complexity Summary
─────────────────────────────────────────────────────────────────────────────
  Let n  = total number of unique IOCs after deduplication
      k  = ThreadPoolExecutor worker count  (default 10)
      p  = max relationship-endpoint pages fetched per IP  (currently 1)

  IOC loading & classification : O(n)
  Deduplication                : O(n)          – single-pass with a set
  VT API calls (wall-clock)    : O(n·p / k)    – concurrent; p≤3 calls per IP
  VT API calls (CPU/total)     : O(n·p)
  CSV serialisation            : O(n)
  ─────────────────────────────────────────────────────────────────────────
  Overall time  (wall-clock)   : O(n / k)
  Overall space                : O(n)          – result objects + CSV rows
"""

import argparse
import base64
import csv
import ipaddress
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path

import requests

# ─── Constants ────────────────────────────────────────────────────────────────
VT_API_BASE      = "https://www.virustotal.com/api/v3"
DEFAULT_WORKERS  = 10    # concurrent threads; free-tier = 4 req/min → set to 4 if on free tier
REQUEST_TIMEOUT  = 30    # seconds per HTTP request
REL_PAGE_LIMIT   = 40    # max items fetched per relationship page (VT max = 40)

# Leaf-certificate subject names treated as "signed by Microsoft".
# Matched case-insensitively and EXACTLY against the first (leaf) entry of
# VT's signature_info.signers chain - a substring match would let look-alike
# names such as "Microsoft Updates Ltd" through.  Extend as needed.
MS_SIGNER_ALLOWLIST = frozenset({
    "microsoft corporation",
    "microsoft windows",
    "microsoft windows publisher",
    "microsoft windows hardware compatibility publisher",
    "microsoft windows early launch anti-malware publisher",
})

# ─── IOC type constants ───────────────────────────────────────────────────────
T_IP     = "ip"
T_DOMAIN = "domain"
T_URL    = "url"
T_HASH   = "hash"
T_SKIP   = "skip"

# ─── Compiled regex patterns (compiled once at import) ───────────────────────
_RE_HASH   = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$"
)
_RE_URL    = re.compile(r"^https?://", re.IGNORECASE)
_RE_DOMAIN = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


# ═══════════════════════════════════════════════════════════════════════════════
#  Data containers (plain dataclasses → easy dict serialisation for CSV)
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class IPResult:
    ioc:                str
    vt_verdict:         str = "N/A"   # Good / Bad
    vt_asn:             str = "N/A"   # Autonomous System Number
    vt_asl:             str = "N/A"   # Autonomous System Label (as_owner)
    vt_country:         str = "N/A"   # ISO country code
    vt_bad_file_count:  int = 0       # communicating + referrer files w/ malicious > 0
    error:              str = ""

@dataclass
class DomainResult:
    ioc:                  str
    vt_verdict:           str = "N/A"
    vt_malicious_count:   int = 0
    vt_suspicious_count:  int = 0
    vt_categories:        str = "N/A"
    vt_registrar:         str = "N/A"
    vt_creation_date:     str = "N/A"
    error:                str = ""

@dataclass
class URLResult:
    ioc:                  str
    vt_verdict:           str = "N/A"
    vt_malicious_count:   int = 0
    vt_suspicious_count:  int = 0
    vt_final_url:         str = "N/A"
    vt_title:             str = "N/A"
    error:                str = ""

@dataclass
class HashResult:
    ioc:                  str
    vt_verdict:           str = "N/A"   # Good / Bad (after Microsoft-signed override)
    vt_vendor_verdict:    str = "N/A"   # raw vendor-based Good / Bad (before override)
    vt_ms_signed:         str = "No"    # Yes if validly signed by an allow-listed MS signer
    vt_signature_status:  str = "N/A"   # VT signature_info.verified (Signed / Unsigned / ...)
    vt_signer:            str = "N/A"   # leaf signer name
    vt_malicious_count:   int = 0
    vt_name:              str = "N/A"
    vt_type_description:  str = "N/A"
    vt_size_bytes:        str = "N/A"
    vt_first_seen:        str = "N/A"
    vt_sha256:            str = "N/A"
    error:                str = ""


# CSV column ordering for each type (controls header order)
IP_FIELDS     = ["ioc", "vt_verdict", "vt_asn", "vt_asl", "vt_country",
                 "vt_bad_file_count", "error"]
DOMAIN_FIELDS = ["ioc", "vt_verdict", "vt_malicious_count", "vt_suspicious_count",
                 "vt_categories", "vt_registrar", "vt_creation_date", "error"]
URL_FIELDS    = ["ioc", "vt_verdict", "vt_malicious_count", "vt_suspicious_count",
                 "vt_final_url", "vt_title", "error"]
HASH_FIELDS   = ["ioc", "vt_verdict", "vt_vendor_verdict", "vt_ms_signed",
                 "vt_signature_status", "vt_signer",
                 "vt_malicious_count", "vt_name",
                 "vt_type_description", "vt_size_bytes", "vt_first_seen",
                 "vt_sha256", "error"]


# ═══════════════════════════════════════════════════════════════════════════════
#  IOC Classifier  –  O(1) per IOC, O(n) overall
# ═══════════════════════════════════════════════════════════════════════════════

def classify_ioc(raw: str) -> tuple[str, str]:
    """
    Classify a raw IOC string into one of: T_IP, T_DOMAIN, T_URL, T_HASH, T_SKIP.

    Returns
    -------
    (ioc_type, normalised_value)
        ioc_type       : one of the T_* constants
        normalised_value: lowercased hashes; original case for everything else
    """
    value = raw.strip()
    if not value:
        return T_SKIP, value

    # 1. Hash  (MD5 / SHA-1 / SHA-256 / SHA-512)
    if _RE_HASH.match(value):
        return T_HASH, value.lower()

    # 2. URL
    if _RE_URL.match(value):
        return T_URL, value

    # 3. IP address  (ipaddress handles both IPv4 and IPv6)
    try:
        ip_obj = ipaddress.ip_address(value)
        if (
            ip_obj.is_private      or
            ip_obj.is_loopback     or
            ip_obj.is_link_local   or
            ip_obj.is_multicast    or
            ip_obj.is_reserved     or
            ip_obj.is_unspecified
        ):
            return T_SKIP, value   # Non-routable – skip VT query
        return T_IP, value
    except ValueError:
        pass

    # 4. Domain  (fallback after IP check)
    if _RE_DOMAIN.match(value):
        return T_DOMAIN, value.lower()

    # 5. Unknown / unsupported
    return T_SKIP, value


# ═══════════════════════════════════════════════════════════════════════════════
#  VirusTotal API Client
# ═══════════════════════════════════════════════════════════════════════════════

class VTClient:
    """
    Thin, thread-safe VirusTotal v3 API wrapper.
    The underlying requests.Session is shared across threads; requests itself
    is thread-safe for concurrent GET calls.
    """

    def __init__(self, api_key: str) -> None:
        self._session = requests.Session()
        self._session.headers.update({
            "x-apikey": api_key,
            "Accept":   "application/json",
        })

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _get(self, endpoint: str) -> dict:
        """Perform a GET against {VT_API_BASE}{endpoint} and return parsed JSON."""
        resp = self._session.get(
            f"{VT_API_BASE}{endpoint}",
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json()

    def _relationship_bad_count(self, base: str, relationship: str) -> int:
        """
        Fetch the first page of a VT relationship endpoint and return the
        count of items where last_analysis_stats.malicious > 0.

        Only the first page (≤ REL_PAGE_LIMIT items) is fetched.  This keeps
        the per-IP call count bounded and predictable.
        """
        try:
            data = self._get(f"{base}/{relationship}?limit={REL_PAGE_LIMIT}")
            return sum(
                1 for item in data.get("data", [])
                if item.get("attributes", {})
                         .get("last_analysis_stats", {})
                         .get("malicious", 0) > 0
            )
        except Exception:
            return 0   # relationship unavailable – degrade gracefully

    @staticmethod
    def _microsoft_signature(attrs: dict) -> tuple[bool, str, str]:
        """
        Inspect VT's signature_info block.

        Returns (is_ms_signed, verified_status, leaf_signer).
        is_ms_signed is True only when BOTH hold:
          1. signature_info.verified == "Signed"  (valid signature; expired,
             revoked, invalid or unsigned files never qualify), and
          2. the leaf signer (first entry of the ';'-separated signers chain)
             exactly matches MS_SIGNER_ALLOWLIST (case-insensitive).
        """
        sig      = attrs.get("signature_info") or {}
        verified = str(sig.get("verified") or "N/A")
        signers  = str(sig.get("signers") or "")
        leaf     = signers.split(";", 1)[0].strip()
        is_ms    = (
            verified.lower() == "signed"
            and leaf.lower() in MS_SIGNER_ALLOWLIST
        )
        return is_ms, verified, leaf or "N/A"

    @staticmethod
    def _ts_to_date(timestamp) -> str:
        """Convert a Unix timestamp to YYYY-MM-DD (UTC), or 'N/A'."""
        try:
            return time.strftime("%Y-%m-%d", time.gmtime(int(timestamp)))
        except (TypeError, ValueError):
            return "N/A"

    # ── Public query methods (one per IOC type) ───────────────────────────────

    def query_ip(self, ip: str) -> IPResult:
        """
        Query /ip_addresses/{ip}.
        Also fetches communicating_files + referrer_files relationship pages
        to compute vt_bad_file_count.  Total: up to 3 HTTP requests per IP.
        """
        result = IPResult(ioc=ip)
        try:
            data  = self._get(f"/ip_addresses/{ip}")
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})

            malicious = stats.get("malicious", 0)
            result.vt_verdict  = "Bad" if malicious > 0 else "Good"
            result.vt_asn      = str(attrs.get("asn", "N/A"))
            result.vt_asl      = str(attrs.get("as_owner", "N/A"))
            result.vt_country  = str(attrs.get("country", "N/A"))

            base = f"/ip_addresses/{ip}"
            comm_bad = self._relationship_bad_count(base, "communicating_files")
            ref_bad  = self._relationship_bad_count(base, "referrer_files")
            result.vt_bad_file_count = comm_bad + ref_bad

        except requests.HTTPError as exc:
            result.error = f"HTTP {exc.response.status_code}"
        except requests.RequestException as exc:
            result.error = f"RequestError: {exc}"
        except Exception as exc:
            result.error = f"Unexpected: {exc}"
        return result

    def query_domain(self, domain: str) -> DomainResult:
        """Query /domains/{domain}."""
        result = DomainResult(ioc=domain)
        try:
            data  = self._get(f"/domains/{domain}")
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})

            malicious  = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            result.vt_verdict          = "Bad" if (malicious + suspicious) > 0 else "Good"
            result.vt_malicious_count  = malicious
            result.vt_suspicious_count = suspicious
            result.vt_registrar        = attrs.get("registrar", "N/A") or "N/A"
            cats                       = attrs.get("categories", {})
            result.vt_categories       = ", ".join(sorted(set(cats.values()))) if cats else "N/A"
            result.vt_creation_date    = self._ts_to_date(attrs.get("creation_date"))

        except requests.HTTPError as exc:
            result.error = f"HTTP {exc.response.status_code}"
        except requests.RequestException as exc:
            result.error = f"RequestError: {exc}"
        except Exception as exc:
            result.error = f"Unexpected: {exc}"
        return result

    def query_url(self, url: str) -> URLResult:
        """
        Query /urls/{url_id}.
        VT URL ID = base64url-encoded URL (no padding).
        """
        result = URLResult(ioc=url)
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
            data   = self._get(f"/urls/{url_id}")
            attrs  = data.get("data", {}).get("attributes", {})
            stats  = attrs.get("last_analysis_stats", {})

            malicious  = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            result.vt_verdict          = "Bad" if (malicious + suspicious) > 0 else "Good"
            result.vt_malicious_count  = malicious
            result.vt_suspicious_count = suspicious
            result.vt_final_url        = attrs.get("last_final_url", url) or url
            result.vt_title            = attrs.get("title", "N/A") or "N/A"

        except requests.HTTPError as exc:
            result.error = f"HTTP {exc.response.status_code}"
        except requests.RequestException as exc:
            result.error = f"RequestError: {exc}"
        except Exception as exc:
            result.error = f"Unexpected: {exc}"
        return result

    def query_hash(self, file_hash: str) -> HashResult:
        """Query /files/{hash}."""
        result = HashResult(ioc=file_hash)
        try:
            data  = self._get(f"/files/{file_hash}")
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})

            malicious = stats.get("malicious", 0)

            is_ms, sig_status, signer = self._microsoft_signature(attrs)

            result.vt_vendor_verdict   = "Bad" if malicious > 0 else "Good"
            # Microsoft-signed override: ignore vendor detections entirely.
            result.vt_verdict          = "Good" if is_ms else result.vt_vendor_verdict
            result.vt_ms_signed        = "Yes" if is_ms else "No"
            result.vt_signature_status = sig_status
            result.vt_signer           = signer
            result.vt_malicious_count  = malicious   # raw count, never altered
            result.vt_name            = (
                attrs.get("meaningful_name")
                or next(iter(attrs.get("names", [])), "N/A")
            )
            result.vt_type_description = attrs.get("type_description", "N/A") or "N/A"
            result.vt_size_bytes       = str(attrs.get("size", "N/A"))
            result.vt_first_seen       = self._ts_to_date(attrs.get("first_submission_date"))
            result.vt_sha256           = attrs.get("sha256", "N/A") or "N/A"

        except requests.HTTPError as exc:
            result.error = f"HTTP {exc.response.status_code}"
        except requests.RequestException as exc:
            result.error = f"RequestError: {exc}"
        except Exception as exc:
            result.error = f"Unexpected: {exc}"
        return result


# ═══════════════════════════════════════════════════════════════════════════════
#  CSV writer  –  O(n) for n rows
# ═══════════════════════════════════════════════════════════════════════════════

def write_csv(path: Path, fieldnames: list[str], results: list) -> None:
    """Serialise a list of dataclass instances to a CSV file."""
    if not results:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for r in results:
            writer.writerow(asdict(r))
    print(f"    [+] {len(results):>4} record(s)  →  {path}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Argument parser
# ═══════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vt_ioc_query.py",
        description=(
            "Query IOCs (IP / Domain / URL / Hash) against VirusTotal v3 API "
            "and export enriched results to per-type CSV files."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=r"""
Environment
-----------
  VT_API_KEY   VirusTotal API key  (required)
  Usage:  export VT_API_KEY='<key>'

Examples
--------
  # Single IOC
  python vt_ioc_query.py -i 8.8.8.8

  # Multiple mixed IOCs, custom output dir
  python vt_ioc_query.py \
      -i 8.8.8.8 1.1.1.1 google.com \
         https://evil.example/payload.exe \
         d41d8cd98f00b204e9800998ecf8427e \
      -o ./results

  # IOC list from file  (one IOC per line; lines starting with # are ignored)
  python vt_ioc_query.py -f iocs.txt -o ./results

  # Reduce workers for free-tier rate limiting (4 req/min)
  python vt_ioc_query.py -f iocs.txt -w 1
        """,
    )

    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "-i", "--ioc",
        nargs="+",
        metavar="IOC",
        help="One or more IOC values (space-separated)",
    )
    source.add_argument(
        "-f", "--file",
        metavar="FILE",
        help="Path to a file containing one IOC per line (# = comment)",
    )

    parser.add_argument(
        "-o", "--output",
        default="./vt_results",
        metavar="DIR",
        help="Output directory for CSV files  (default: ./vt_results)",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        metavar="N",
        help=(
            f"Concurrent worker threads  (default: {DEFAULT_WORKERS}). "
            "Set to 1–4 on VT free-tier to avoid rate limiting."
        ),
    )
    return parser


# ═══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    # ── 1. Validate API key ───────────────────────────────────────────────────
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        parser.error(
            "VT_API_KEY environment variable is not set.\n"
            "  Fix:  export VT_API_KEY='<your_virustotal_api_key>'"
        )

    # ── 2. Load raw IOCs ──────────────────────────────────────────────────────
    if args.ioc:
        raw_iocs: list[str] = args.ioc
    else:
        ioc_file = Path(args.file)
        if not ioc_file.is_file():
            parser.error(f"IOC file not found: {ioc_file}")
        raw_iocs = [
            line.strip()
            for line in ioc_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    if not raw_iocs:
        parser.error("No IOCs supplied.")

    # ── 3. Classify and deduplicate  –  O(n) ─────────────────────────────────
    buckets: dict[str, list[str]] = {T_IP: [], T_DOMAIN: [], T_URL: [], T_HASH: []}
    skipped: list[tuple[str, str]] = []

    seen_global: set[str] = set()   # global dedup across all types
    for raw in raw_iocs:
        ioc_type, normalised = classify_ioc(raw)

        if ioc_type == T_SKIP:
            skipped.append((raw, "non-public or unrecognised"))
            continue

        key = f"{ioc_type}::{normalised}"
        if key in seen_global:
            continue
        seen_global.add(key)
        buckets[ioc_type].append(normalised)

    total = sum(len(v) for v in buckets.values())

    # ── 4. Print summary ──────────────────────────────────────────────────────
    print(
        f"\n[*] IOC classification summary\n"
        f"    IP      : {len(buckets[T_IP]):>4}\n"
        f"    Domain  : {len(buckets[T_DOMAIN]):>4}\n"
        f"    URL     : {len(buckets[T_URL]):>4}\n"
        f"    Hash    : {len(buckets[T_HASH]):>4}\n"
        f"    Skipped : {len(skipped):>4}  "
        f"(private/loopback/reserved IPs or unrecognised format)\n"
        f"    ─────────────────────────────\n"
        f"    Total to query : {total}"
    )
    for ioc_val, reason in skipped:
        print(f"    [-] SKIP  {ioc_val!r:50s}  ({reason})")

    if total == 0:
        print("\n[!] Nothing to query. Exiting.")
        sys.exit(0)

    # ── 5. Dispatch concurrent VT queries  –  O(n·p / k) wall-clock ──────────
    client = VTClient(api_key)

    # Flat list of (type, value) preserving per-type ordering
    dispatch: list[tuple[str, str]] = (
        [(T_IP,     v) for v in buckets[T_IP]]     +
        [(T_DOMAIN, v) for v in buckets[T_DOMAIN]]  +
        [(T_URL,    v) for v in buckets[T_URL]]     +
        [(T_HASH,   v) for v in buckets[T_HASH]]
    )

    query_fn = {
        T_IP:     client.query_ip,
        T_DOMAIN: client.query_domain,
        T_URL:    client.query_url,
        T_HASH:   client.query_hash,
    }

    ip_results:     list[IPResult]     = []
    domain_results: list[DomainResult] = []
    url_results:    list[URLResult]    = []
    hash_results:   list[HashResult]   = []

    bucket_results = {
        T_IP:     ip_results,
        T_DOMAIN: domain_results,
        T_URL:    url_results,
        T_HASH:   hash_results,
    }

    print(f"\n[*] Querying VirusTotal with {args.workers} worker(s) …\n")
    done = 0

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        future_meta = {
            pool.submit(query_fn[ioc_type], value): (ioc_type, value)
            for ioc_type, value in dispatch
        }
        for future in as_completed(future_meta):
            ioc_type, value = future_meta[future]
            done += 1
            progress = f"[{done:>{len(str(total))}}/{total}]"
            try:
                result = future.result()
                verdict_str = f"verdict={result.vt_verdict}"
                err_str     = f"  ERR: {result.error}" if result.error else ""
                print(
                    f"    {progress} {ioc_type.upper():<6}  "
                    f"{value[:70]:<70}  {verdict_str}{err_str}"
                )
                bucket_results[ioc_type].append(result)
            except Exception as exc:
                print(f"    {progress} {ioc_type.upper():<6}  {value[:70]:<70}  UNHANDLED: {exc}")

    # ── 6. Write CSVs  –  O(n) ───────────────────────────────────────────────
    out_dir = Path(args.output)
    print(f"\n[*] Writing results to {out_dir}/\n")
    write_csv(out_dir / "ip_results.csv",     IP_FIELDS,     ip_results)
    write_csv(out_dir / "domain_results.csv", DOMAIN_FIELDS, domain_results)
    write_csv(out_dir / "url_results.csv",    URL_FIELDS,    url_results)
    write_csv(out_dir / "hash_results.csv",   HASH_FIELDS,   hash_results)
    print("\n[+] All done.\n")


if __name__ == "__main__":
    main()
