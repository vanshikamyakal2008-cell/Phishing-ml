"""
live_detector.py — PhishGuard AI Live URL Detection
====================================================
Analyzes any URL from the terminal using the existing ML pipeline.

Usage:
    python live_detector.py "https://example.com"
    python live_detector.py --demo
    python live_detector.py --help

IMPORTANT: This tool performs passive, read-only HTTP GET requests only.
It does NOT submit forms, enter credentials, or interact with accounts.
It is a defensive phishing-detection prototype.
"""

import sys
import os
import json
import requests
from requests.exceptions import (
    ConnectionError as ReqConnectionError,
    Timeout as ReqTimeout,
    SSLError as ReqSSLError,
    TooManyRedirects as ReqTooManyRedirects,
    InvalidURL as ReqInvalidURL,
)
import argparse
import re
import time
from urllib.parse import urlparse

# ── Existing analyzers & risk engine (reused unchanged) ─────────────────────
from analyzers.html_analyzer import HTMLAnalyzer
from analyzers.url_analyzer import URLAnalyzer
from risk_engine import RiskEngine

# ── Constants ────────────────────────────────────────────────────────────────
DATASET_REAL_DIR = os.path.join("dataset", "real")
DATASET_SUSPICIOUS_DIR = os.path.join("dataset", "suspicious")
REQUEST_TIMEOUT = 10          # seconds before giving up on HTTP fetch
USER_AGENT = (
    "Mozilla/5.0 (compatible; PhishGuardAI/1.0; +https://github.com/phishguard)"
)
MAX_HTML_BYTES = 5 * 1024 * 1024   # 5 MB cap — avoid downloading giant pages


# ─────────────────────────────────────────────────────────────────────────────
# URL VALIDATION
# ─────────────────────────────────────────────────────────────────────────────

def validate_url(url: str) -> tuple[bool, str]:
    """
    Returns (is_valid, error_message).
    Accepts http:// and https:// schemes only.
    """
    if not url or not isinstance(url, str):
        return False, "URL must be a non-empty string."

    url = url.strip()

    # Ensure scheme is present
    if not url.startswith(("http://", "https://")):
        return False, (
            f"Invalid URL scheme. Only http:// and https:// are supported.\n"
            f"  Got: '{url}'\n"
            f"  Try: 'https://{url}'"
        )

    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, f"URL parse error: {e}"

    if not parsed.netloc:
        return False, f"URL has no valid hostname: '{url}'"

    # Very basic hostname sanity check (not DNS — just structure)
    hostname = parsed.hostname or ""
    if not hostname:
        return False, "URL is missing a hostname."

    # Reject local/private targets to prevent SSRF
    private_patterns = [
        r"^localhost$",
        r"^127\.\d+\.\d+\.\d+$",
        r"^10\.\d+\.\d+\.\d+$",
        r"^192\.168\.\d+\.\d+$",
        r"^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$",
        r"^::1$",
        r"^0\.0\.0\.0$",
    ]
    for pattern in private_patterns:
        if re.match(pattern, hostname):
            return False, (
                f"Private/loopback addresses are not allowed: '{hostname}'"
            )

    return True, ""


# ─────────────────────────────────────────────────────────────────────────────
# HTML FETCH
# ─────────────────────────────────────────────────────────────────────────────

def fetch_html(url: str) -> tuple[str | None, str]:
    """
    Safely fetches the HTML content of a URL.
    Returns (html_content, error_message).
    html_content is None on any failure.

    Handles:
    - Connection timeout
    - DNS failure
    - SSL errors
    - HTTP errors (4xx, 5xx)
    - Oversized responses
    """
    headers = {"User-Agent": USER_AGENT}

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            stream=True,             # stream so we can cap size
            verify=True,             # enforce SSL cert validation
        )
        response.raise_for_status()  # raises for 4xx / 5xx

        # Read up to MAX_HTML_BYTES
        content_bytes = b""
        for chunk in response.iter_content(chunk_size=8192):
            content_bytes += chunk
            if len(content_bytes) >= MAX_HTML_BYTES:
                break

        # Decode using response encoding, fallback to utf-8
        encoding = response.encoding or "utf-8"
        try:
            html = content_bytes.decode(encoding, errors="replace")
        except (LookupError, UnicodeDecodeError):
            html = content_bytes.decode("utf-8", errors="replace")

        if not html.strip():
            return None, "Server returned an empty response body."

        return html, ""

    except ReqTimeout:
        return None, (
            f"Request timed out after {REQUEST_TIMEOUT}s. "
            "The server is too slow or unreachable."
        )
    except ReqSSLError as e:
        return None, f"SSL certificate error: {e}"
    except ReqConnectionError as e:
        msg = str(e)
        if "Failed to establish" in msg or "Name or service not known" in msg or "nodename" in msg.lower():
            return None, f"DNS resolution failed or host unreachable: {url}"
        return None, f"Connection error: {e}"
    except ReqTooManyRedirects:
        return None, "Too many redirects — possible redirect loop."
    except ReqInvalidURL as e:
        return None, f"Malformed URL passed to requests: {e}"
    except Exception as e:
        return None, f"HTTP fetch failed: {type(e).__name__}: {e}"


# ─────────────────────────────────────────────────────────────────────────────
# VISUAL SCREENSHOT (optional — requires playwright)
# ─────────────────────────────────────────────────────────────────────────────

def capture_screenshot(url: str, output_path: str) -> tuple[bool, str]:
    """
    Attempts to capture a full-page screenshot using playwright.
    Returns (success, message).

    If playwright is not installed, returns (False, reason) — no fake scores.
    """
    try:
        from playwright.sync_api import sync_playwright, Error as PlaywrightError
    except ImportError:
        return False, (
            "playwright not installed. "
            "Install with: pip install playwright && playwright install chromium"
        )

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.set_extra_http_headers({"User-Agent": USER_AGENT})
            page.goto(url, timeout=REQUEST_TIMEOUT * 1000, wait_until="domcontentloaded")
            page.screenshot(path=output_path, full_page=False)
            browser.close()
        return True, ""
    except PlaywrightError as e:
        return False, f"Playwright error: {e}"
    except Exception as e:
        return False, f"Screenshot capture failed: {type(e).__name__}: {e}"


# ─────────────────────────────────────────────────────────────────────────────
# VISUAL ANALYSIS (reuses existing VisualAnalyzer)
# ─────────────────────────────────────────────────────────────────────────────

def run_visual_analysis(url: str, tmp_screenshot_path: str) -> dict:
    """
    Attempts to:
    1. Capture a screenshot of the live URL.
    2. Pass it through the existing VisualAnalyzer against reference dataset.

    Returns a dict with keys:
        visual_available    bool
        visual_similarity   float | None
        visual_brand_match  str | None
        all_similarities    dict | None
        visual_status       str  (human-readable)
    """
    from analyzers.visual_analyzer import VisualAnalyzer

    # Step 1 — try to capture screenshot
    captured, cap_err = capture_screenshot(url, tmp_screenshot_path)
    if not captured:
        return {
            "visual_available": False,
            "visual_similarity": None,
            "visual_brand_match": None,
            "all_similarities": None,
            "visual_status": f"unavailable: {cap_err}",
        }

    # Step 2 — run VisualAnalyzer
    try:
        visual_analyzer = VisualAnalyzer()
        visual_analyzer.load_references(DATASET_REAL_DIR)
        result = visual_analyzer.analyze(tmp_screenshot_path)
        return {
            "visual_available": True,
            "visual_similarity": round(result["similarity_score"], 4),
            "visual_brand_match": result["best_match_brand"],
            "all_similarities": {k: round(v, 4) for k, v in result["all_similarities"].items()},
            "visual_status": "completed",
        }
    except Exception as e:
        return {
            "visual_available": False,
            "visual_similarity": None,
            "visual_brand_match": None,
            "all_similarities": None,
            "visual_status": f"unavailable: visual analysis error: {e}",
        }
    finally:
        # Clean up temp screenshot
        if os.path.exists(tmp_screenshot_path):
            try:
                os.remove(tmp_screenshot_path)
            except OSError:
                pass


# ─────────────────────────────────────────────────────────────────────────────
# CORE ANALYSIS PIPELINE
# ─────────────────────────────────────────────────────────────────────────────

def analyze_url(url: str, verbose: bool = True) -> dict:
    """
    Full live-detection pipeline for a given URL.
    Reuses: HTMLAnalyzer, URLAnalyzer, VisualAnalyzer (if available), RiskEngine.

    Returns a structured result dict.
    """
    t_start = time.time()

    # ── Step 1: URL analysis (always runs first, needs no network) ────────────
    url_analyzer = URLAnalyzer()
    url_result = url_analyzer.analyze(url)
    url_risk = url_result["url_risk"]

    if verbose:
        print(f"\n[1/4] URL Analysis")
        print(f"      URL Risk Score : {url_risk:.4f}")
        signals = url_result["signals"]
        if signals:
            for s in signals:
                print(f"        ⚠  {s}")
        else:
            print("        ✓  No suspicious URL signals detected.")

    # ── Step 2: Fetch HTML ────────────────────────────────────────────────────
    if verbose:
        print(f"\n[2/4] Fetching HTML  (timeout={REQUEST_TIMEOUT}s) ...")

    html_content, fetch_error = fetch_html(url)

    if html_content is None:
        if verbose:
            print(f"      ✗ HTML fetch failed: {fetch_error}")
        elapsed = round(time.time() - t_start, 2)
        return {
            "target_url": url,
            "brand_match": "unknown",
            "html_similarity": None,
            "visual_analysis": "unavailable",
            "visual_similarity": None,
            "url_risk": round(url_risk, 4),
            "triggered_signals": url_result["signals"],
            "final_risk_score": None,
            "risk_level": "UNKNOWN",
            "analysis_status": f"failed: {fetch_error}",
            "elapsed_seconds": elapsed,
        }

    if verbose:
        print(f"      ✓ HTML fetched ({len(html_content):,} characters).")

    # ── Step 3: HTML similarity ───────────────────────────────────────────────
    if verbose:
        print(f"\n[3/4] HTML Similarity Analysis ...")

    try:
        html_analyzer = HTMLAnalyzer()
        html_analyzer.load_references(DATASET_REAL_DIR)
        html_result = html_analyzer.analyze(html_content)

        best_html_brand = html_result["best_match_brand"]
        best_html_score = html_result["similarity_score"]
        all_html_sims   = html_result["all_similarities"]

        if verbose:
            print(f"      Best HTML match : {best_html_brand.upper()} ({best_html_score:.4f})")
            for brand, sim in sorted(all_html_sims.items(), key=lambda x: x[1], reverse=True):
                print(f"        - {brand.capitalize()}: {sim:.4f}")

        html_ok = True
        html_error = ""

    except Exception as e:
        html_ok = False
        html_error = str(e)
        best_html_brand = "unknown"
        best_html_score = 0.0
        all_html_sims = {}
        if verbose:
            print(f"      ✗ HTML analysis failed: {e}")

    # ── Step 4: Visual analysis (optional) ────────────────────────────────────
    if verbose:
        print(f"\n[4/4] Visual Analysis ...")

    tmp_screenshot = os.path.join("dataset", "_live_tmp_screenshot.png")
    visual_info = run_visual_analysis(url, tmp_screenshot)

    if verbose:
        if visual_info["visual_available"]:
            print(f"      Best visual match : {visual_info['visual_brand_match'].upper()} "
                  f"({visual_info['visual_similarity']:.4f})")
            for brand, sim in sorted(
                visual_info["all_similarities"].items(), key=lambda x: x[1], reverse=True
            ):
                print(f"        - {brand.capitalize()}: {sim:.4f}")
        else:
            print(f"      ⚠  Visual: {visual_info['visual_status']}")

    # ── Determine best brand match (HTML + visual if available) ───────────────
    if visual_info["visual_available"] and html_ok:
        # Combined 50/50 HTML + Visual per-brand selection
        best_brand = None
        max_combined = -1.0
        for brand in all_html_sims:
            h_sim = all_html_sims[brand]
            v_sim = visual_info["all_similarities"].get(brand, 0.0)
            combined = 0.5 * h_sim + 0.5 * v_sim
            if combined > max_combined:
                max_combined = combined
                best_brand = brand
        matched_html_sim = all_html_sims.get(best_brand, 0.0)
        matched_vis_sim  = visual_info["all_similarities"].get(best_brand, 0.0)
    elif html_ok:
        # HTML only
        best_brand = best_html_brand
        matched_html_sim = best_html_score
        matched_vis_sim  = None
    else:
        # Only URL available
        best_brand = "unknown"
        matched_html_sim = None
        matched_vis_sim  = None

    # ── Risk Engine ───────────────────────────────────────────────────────────
    risk_engine = RiskEngine()

    # Use 0.0 as stand-ins for unavailable scores; adjust weights accordingly
    html_for_engine   = matched_html_sim if matched_html_sim is not None else 0.0
    visual_for_engine = matched_vis_sim  if matched_vis_sim  is not None else 0.0

    # If both HTML and visual are unavailable, use a URL-only mode:
    # override weights so URL is the sole contributor
    if matched_html_sim is None and matched_vis_sim is None:
        risk_engine_to_use = RiskEngine(weights={"html": 0.0, "visual": 0.0, "url": 1.0})
        analysis_note = "URL-only mode (HTML fetch failed)"
    elif matched_vis_sim is None:
        risk_engine_to_use = RiskEngine(weights={"html": 0.75, "visual": 0.0, "url": 0.25})
        analysis_note = "HTML + URL mode (visual analysis unavailable)"
    else:
        risk_engine_to_use = risk_engine
        analysis_note = "full pipeline (HTML + Visual + URL)"

    evaluation = risk_engine_to_use.evaluate(
        html_similarity=html_for_engine,
        visual_similarity=visual_for_engine,
        url_risk=url_risk,
    )

    elapsed = round(time.time() - t_start, 2)

    return {
        "target_url": url,
        "brand_match": best_brand,
        "html_similarity": round(matched_html_sim, 4) if matched_html_sim is not None else "unavailable",
        "html_all_similarities": {k: round(v, 4) for k, v in all_html_sims.items()} if all_html_sims else "unavailable",
        "visual_analysis": visual_info["visual_status"],
        "visual_similarity": visual_info["visual_similarity"],
        "visual_all_similarities": visual_info["all_similarities"],
        "url_risk": round(url_risk, 4),
        "triggered_signals": url_result["signals"],
        "final_risk_score": evaluation["score"],
        "risk_level": evaluation["level"],
        "analysis_mode": analysis_note,
        "analysis_status": "completed" if html_ok else f"partial: {html_error}",
        "elapsed_seconds": elapsed,
    }


# ─────────────────────────────────────────────────────────────────────────────
# DEMO MODE (offline — uses existing dataset/suspicious pages)
# ─────────────────────────────────────────────────────────────────────────────

def run_demo_mode(verbose: bool = True) -> list[dict]:
    """
    Runs the pipeline against the existing offline dataset/suspicious pages.
    Does NOT make any network requests.
    Reuses HTMLAnalyzer, VisualAnalyzer, URLAnalyzer, RiskEngine exactly.
    """
    DEMO_URLS_MAP = {
        "google_lookalike": "http://secure-google-login-verification.com/login.html",
        "paypal_lookalike": "http://paypal-security-update.net/login.php",
    }

    if not os.path.isdir(DATASET_SUSPICIOUS_DIR):
        print(f"[!] Demo dataset not found at '{DATASET_SUSPICIOUS_DIR}'.")
        print("    Run: python generate_dataset.py")
        return []

    if verbose:
        print("\n[DEMO MODE] Using offline dataset — no network requests made.\n")

    from analyzers.visual_analyzer import VisualAnalyzer

    html_analyzer   = HTMLAnalyzer()
    visual_analyzer = VisualAnalyzer()
    url_analyzer    = URLAnalyzer()
    risk_engine     = RiskEngine()

    html_analyzer.load_references(DATASET_REAL_DIR)
    visual_analyzer.load_references(DATASET_REAL_DIR)

    results = []

    for target_name in sorted(os.listdir(DATASET_SUSPICIOUS_DIR)):
        target_path = os.path.join(DATASET_SUSPICIOUS_DIR, target_name)
        if not os.path.isdir(target_path):
            continue

        html_file       = os.path.join(target_path, "page.html")
        screenshot_file = os.path.join(target_path, "screenshot.png")

        if not os.path.exists(html_file) or not os.path.exists(screenshot_file):
            print(f"[!] Skipping '{target_name}': missing files.")
            continue

        sim_url = DEMO_URLS_MAP.get(target_name, f"http://{target_name}.example.com/login")

        if verbose:
            print(f"  Analyzing: {target_name}")
            print(f"  {'─' * 40}")

        with open(html_file, "r", encoding="utf-8") as f:
            html_content = f.read()

        html_res   = html_analyzer.analyze(html_content)
        visual_res = visual_analyzer.analyze(screenshot_file)
        url_res    = url_analyzer.analyze(sim_url)

        # Best brand (50/50 combined)
        best_brand   = None
        max_combined = -1.0
        for brand in html_res["all_similarities"]:
            h = html_res["all_similarities"][brand]
            v = visual_res["all_similarities"].get(brand, 0.0)
            if (0.5 * h + 0.5 * v) > max_combined:
                max_combined = 0.5 * h + 0.5 * v
                best_brand = brand

        matched_html = html_res["all_similarities"][best_brand]
        matched_vis  = visual_res["all_similarities"].get(best_brand, 0.0)
        url_risk     = url_res["url_risk"]

        evaluation = risk_engine.evaluate(matched_html, matched_vis, url_risk)

        result = {
            "target_url":        sim_url,
            "brand_match":       best_brand,
            "html_similarity":   round(matched_html, 4),
            "visual_similarity": round(matched_vis,  4),
            "url_risk":          round(url_risk, 4),
            "triggered_signals": url_res["signals"],
            "final_risk_score":  evaluation["score"],
            "risk_level":        evaluation["level"],
            "analysis_mode":     "demo (offline dataset)",
            "analysis_status":   "completed",
        }
        results.append(result)

        if verbose:
            print(f"  HTML Similarity :")
            for b, s in sorted(html_res["all_similarities"].items(), key=lambda x: x[1], reverse=True):
                print(f"    - {b.capitalize()}: {s:.4f}")
            print(f"  Visual Similarity :")
            for b, s in sorted(visual_res["all_similarities"].items(), key=lambda x: x[1], reverse=True):
                print(f"    - {b.capitalize()}: {s:.4f}")
            print(f"  URL Risk Score   : {url_risk:.4f}")
            print(f"  Best Brand Match : {best_brand.upper()}")
            print(f"  Final Risk Score : {evaluation['score']}%")
            print(f"  Risk Level       : {evaluation['level']}")
            sigs = url_res["signals"]
            print(f"  URL Signals      : {', '.join(sigs) if sigs else 'None'}")
            print()

    return results


# ─────────────────────────────────────────────────────────────────────────────
# PRINT FINAL RESULT
# ─────────────────────────────────────────────────────────────────────────────

def print_result_summary(result: dict):
    """Pretty-prints the final result dict to terminal."""
    LEVEL_ICONS = {
        "LOW":      "🟢",
        "MEDIUM":   "🟡",
        "HIGH":     "🟠",
        "CRITICAL": "🔴",
        "UNKNOWN":  "⚪",
    }
    level = result.get("risk_level", "UNKNOWN")
    icon  = LEVEL_ICONS.get(level, "⚪")

    print("\n" + "=" * 60)
    print("  PHISHGUARD AI — LIVE DETECTION RESULT")
    print("=" * 60)
    print(f"  URL          : {result['target_url']}")
    print(f"  Brand Match  : {str(result.get('brand_match', 'unknown')).upper()}")
    print(f"  HTML Sim     : {result.get('html_similarity', 'N/A')}")
    print(f"  Visual Sim   : {result.get('visual_similarity', 'N/A')}")
    print(f"  URL Risk     : {result.get('url_risk', 'N/A')}")
    print(f"  Mode         : {result.get('analysis_mode', 'N/A')}")
    score = result.get("final_risk_score")
    print(f"  Final Score  : {score}%" if score is not None else "  Final Score  : N/A")
    print(f"  Risk Level   : {icon}  {level}")
    print(f"  Status       : {result.get('analysis_status', 'N/A')}")
    elapsed = result.get("elapsed_seconds")
    if elapsed is not None:
        print(f"  Elapsed      : {elapsed}s")
    sigs = result.get("triggered_signals", [])
    if sigs:
        print(f"\n  URL Signals Triggered:")
        for s in sigs:
            print(f"    ⚠  {s}")
    print("=" * 60)
    print("\n  Full JSON Result:")
    print(json.dumps(result, indent=4))
    print()


# ─────────────────────────────────────────────────────────────────────────────
# ARGUMENT PARSER
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="live_detector.py",
        description=(
            "PhishGuard AI — Live URL Phishing Detection\n"
            "============================================\n"
            "Analyzes a live URL using the existing ML pipeline:\n"
            "  • URL heuristic analyzer (always runs)\n"
            "  • HTML structural analyzer via BeautifulSoup + TF-IDF\n"
            "  • Visual analyzer via RMSE (requires playwright for live pages)\n"
            "  • Weighted Risk Engine → final score + LOW/MEDIUM/HIGH/CRITICAL\n\n"
            "DISCLAIMER: Passive read-only GET requests only.\n"
            "No forms are submitted, no credentials are entered."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python live_detector.py 'https://example.com'\n"
            "  python live_detector.py 'http://suspicious-login-paypal.com/verify'\n"
            "  python live_detector.py --demo\n"
            "  python live_detector.py --demo --json-only\n"
        ),
    )

    parser.add_argument(
        "url",
        nargs="?",
        default=None,
        help="The URL to analyze (http:// or https://).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in offline demo mode using the existing dataset/suspicious pages.",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Print only the final JSON result (suppresses step-by-step output).",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Write the JSON result to a file (in addition to terminal output).",
    )
    return parser


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = build_parser()
    args   = parser.parse_args()
    verbose = not args.json_only

    # ── Demo mode ─────────────────────────────────────────────────────────────
    if args.demo:
        if verbose:
            print("=" * 60)
            print("  PHISHGUARD AI — OFFLINE DEMO MODE")
            print("=" * 60)

        results = run_demo_mode(verbose=verbose)

        if not results:
            print("[!] No demo results generated.")
            sys.exit(1)

        if args.json_only:
            print(json.dumps(results, indent=4))
        else:
            print("=" * 60)
            print("  DEMO RESULTS SUMMARY")
            print("=" * 60)
            for r in results:
                level = r.get("risk_level", "UNKNOWN")
                score = r.get("final_risk_score", "N/A")
                brand = str(r.get("brand_match", "unknown")).upper()
                print(f"  {r['target_url']}")
                print(f"    Brand Match : {brand}")
                print(f"    Risk Score  : {score}%  →  {level}")
                print()
            print("  Full JSON:")
            print(json.dumps(results, indent=4))

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=4)
            print(f"\n[✓] Results written to: {args.output}")

        sys.exit(0)

    # ── Live URL mode ─────────────────────────────────────────────────────────
    if not args.url:
        parser.print_help()
        print("\n[!] Error: provide a URL to analyze, or use --demo for offline mode.")
        sys.exit(1)

    url = args.url.strip()

    # Validate
    valid, err = validate_url(url)
    if not valid:
        print(f"\n[!] Invalid URL: {err}")
        sys.exit(1)

    if verbose:
        print("=" * 60)
        print("  PHISHGUARD AI — LIVE URL DETECTION")
        print("=" * 60)
        print(f"  Target: {url}")

    # Run pipeline
    result = analyze_url(url, verbose=verbose)

    if args.json_only:
        print(json.dumps(result, indent=4))
    else:
        print_result_summary(result)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=4)
        print(f"[✓] Result written to: {args.output}")

    # Exit with non-zero code if risk level is HIGH or CRITICAL
    risk_level = result.get("risk_level", "UNKNOWN")
    if risk_level in ("HIGH", "CRITICAL"):
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
