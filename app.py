import os
import json
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Import existing ML code
from analyzers.html_analyzer import HTMLAnalyzer
from analyzers.visual_analyzer import VisualAnalyzer
from analyzers.url_analyzer import URLAnalyzer
from risk_engine import RiskEngine

app = FastAPI(title="PhishGuard AI Backend")

# Enable CORS for the React Dev server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, restrict this. For prototype development, allow all.
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Simulated URLs for safe offline demonstration lookalike pages
DEMO_URLS = {
    "http://secure-google-login-verification.com/login.html": "google_lookalike",
    "http://paypal-security-update.net/login.php": "paypal_lookalike",
    "https://accounts.google.com/signin": "google",
    "https://www.paypal.com/signin": "paypal",
    "https://login.microsoftonline.com/oauth2": "microsoft"
}

# Directories
DATASET_DIR = "dataset"
REAL_DIR = os.path.join(DATASET_DIR, "real")
SUSPICIOUS_DIR = os.path.join(DATASET_DIR, "suspicious")
OUTPUT_FILE = "output.json"

class AnalyzeRequest(BaseModel):
    url: str

def get_history_results():
    if not os.path.exists(OUTPUT_FILE):
        return []
    try:
        with open(OUTPUT_FILE, 'r', encoding='utf-8') as f:
            content = f.read().strip()
            if not content:
                return []
            return json.loads(content)
    except Exception as e:
        print(f"Error reading output.json: {e}")
        return []

def save_to_history(new_result):
    history = get_history_results()
    # Avoid duplicate targets in scan history list
    history = [h for h in history if h.get("target") != new_result.get("target")]
    history.insert(0, new_result)  # Add new scan at top
    try:
        with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
            json.dump(history, f, indent=2)
    except Exception as e:
        print(f"Error writing to output.json: {e}")

@app.get("/api/results")
def get_results():
    """
    Returns history of analyzed scans from output.json.
    """
    return get_history_results()

@app.post("/api/analyze")
def analyze_url(req: AnalyzeRequest):
    """
    Executes ML analysis pipeline on the given URL.
    In prototype mode, if the URL matches an offline demo case,
    it runs the BeautifulSoup, PIL image comparison, and URL heuristics.
    Otherwise, it runs the URL heuristic analyzer and flags the lack of crawlers.
    """
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")

    # Instantiate Analyzers and Risk Engine
    html_analyzer = HTMLAnalyzer()
    visual_analyzer = VisualAnalyzer()
    url_analyzer = URLAnalyzer()
    risk_engine = RiskEngine()

    # Load references
    try:
        html_analyzer.load_references(REAL_DIR)
        visual_analyzer.load_references(REAL_DIR)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to load reference profiles: {e}")

    # Check if URL maps to our offline demo cases
    matched_target = None
    for demo_url, folder_name in DEMO_URLS.items():
        # Match URL by substring or exact match (lowercase, stripping slashes)
        if url.lower().rstrip('/') == demo_url.lower().rstrip('/'):
            matched_target = folder_name
            break

    if matched_target:
        # Resolve target directory based on if it's real/legitimate or suspicious folder
        is_suspicious = True
        target_path = os.path.join(SUSPICIOUS_DIR, matched_target)
        if not os.path.exists(target_path):
            is_suspicious = False
            target_path = os.path.join(REAL_DIR, matched_target)

        if not os.path.exists(target_path):
            raise HTTPException(status_code=404, detail=f"Demo folder '{matched_target}' not found in dataset.")

        html_file = os.path.join(target_path, "page.html")
        screenshot_file = os.path.join(target_path, "screenshot.png")

        if not os.path.exists(html_file) or not os.path.exists(screenshot_file):
            raise HTTPException(status_code=404, detail="Demo target missing page.html or screenshot.png.")

        try:
            with open(html_file, 'r', encoding='utf-8') as f:
                html_content = f.read()
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to read page.html: {e}")

        # Run pipeline
        try:
            # 1. HTML similarity
            html_res = html_analyzer.analyze(html_content)
            # 2. Visual similarity
            visual_res = visual_analyzer.analyze(screenshot_file)
            # 3. URL Risk score
            url_res = url_analyzer.analyze(url)
            url_risk_score = url_res["url_risk"]

            # Find best brand match
            best_brand = None
            max_combined = -1.0
            for brand in html_res["all_similarities"].keys():
                html_sim = html_res["all_similarities"][brand]
                vis_sim = visual_res["all_similarities"].get(brand, 0.0)
                combined = 0.5 * html_sim + 0.5 * vis_sim
                if combined > max_combined:
                    max_combined = combined
                    best_brand = brand

            matched_html_sim = html_res["all_similarities"][best_brand]
            matched_vis_sim = visual_res["all_similarities"].get(best_brand, 0.0)

            # 4. Risk Engine final score
            evaluation = risk_engine.evaluate(
                html_similarity=matched_html_sim,
                visual_similarity=matched_vis_sim,
                url_risk=url_risk_score
            )

            result = {
                "target": matched_target,
                "url": url,
                "brand_match": best_brand,
                "html_similarity": round(matched_html_sim, 4),
                "visual_similarity": round(matched_vis_sim, 4),
                "url_risk": round(url_risk_score, 4),
                "final_risk_score": evaluation["score"],
                "risk_level": evaluation["level"],
                "analysis_status": "completed",
                "triggered_signals": url_res["signals"],
                "is_demo_case": True
            }

            # Save to scan history
            save_to_history(result)
            return result
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"ML Analysis failed: {e}")
    else:
        # Custom live URL entered: Run URL Heuristics, but mock HTML/Visual since crawler isn't present
        try:
            url_res = url_analyzer.analyze(url)
            url_risk_score = url_res["url_risk"]

            # Calculate risk using ONLY URL analyzer (since HTML/Visual similarity are 0)
            evaluation = risk_engine.evaluate(
                html_similarity=0.0,
                visual_similarity=0.0,
                url_risk=url_risk_score
            )

            # Extract possible brand name from keywords or domain
            inferred_brand = "none"
            domain = url_res.get("domain", "")
            for brand in ["google", "paypal", "microsoft"]:
                if brand in domain:
                    inferred_brand = brand
                    break

            result = {
                "target": url_res.get("domain", "custom_site"),
                "url": url,
                "brand_match": inferred_brand,
                "html_similarity": 0.0,
                "visual_similarity": 0.0,
                "url_risk": round(url_risk_score, 4),
                "final_risk_score": evaluation["score"],
                "risk_level": evaluation["level"],
                "analysis_status": "completed",
                "triggered_signals": url_res["signals"],
                "is_demo_case": False,
                "note": "Prototype mode: live crawler unavailable. Showing URL-level heuristics only."
            }

            save_to_history(result)
            return result
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"URL Analysis failed: {e}")
