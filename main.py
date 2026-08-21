import os
import json
from analyzers.html_analyzer import HTMLAnalyzer
from analyzers.visual_analyzer import VisualAnalyzer
from analyzers.url_analyzer import URLAnalyzer
from risk_engine import RiskEngine

# Simulated URLs for safe offline demonstration lookalike pages
DEMO_URLS = {
    "google_lookalike": "http://secure-google-login-verification.com/login.html",
    "paypal_lookalike": "http://paypal-security-update.net/login.php"
}

def main():
    print("=" * 60)
    print("PHISHING & BRAND-LOOKALIKE DETECTION PIPELINE PROTO-TYPE")
    print("=" * 60)
    
    # 1. Initialize Paths
    dataset_dir = "dataset"
    real_dir = os.path.join(dataset_dir, "real")
    suspicious_dir = os.path.join(dataset_dir, "suspicious")
    
    if not os.path.exists(real_dir) or not os.listdir(real_dir):
        print("[!] Dataset real directory is missing or empty. Please run generate_dataset.py first.")
        return
        
    if not os.path.exists(suspicious_dir) or not os.listdir(suspicious_dir):
        print("[!] Dataset suspicious directory is missing or empty. Please run generate_dataset.py first.")
        return

    # 2. Print dataset file inventory
    print("[*] Loaded Dataset Reference Files:")
    for brand in sorted(os.listdir(real_dir)):
        brand_path = os.path.join(real_dir, brand)
        if os.path.isdir(brand_path):
            print(f"  - {brand_path}/page.html")
            print(f"  - {brand_path}/screenshot.png")
            
    print("\n[*] Loaded Suspicious Case Files:")
    for target in sorted(os.listdir(suspicious_dir)):
        target_path = os.path.join(suspicious_dir, target)
        if os.path.isdir(target_path):
            print(f"  - {target_path}/page.html")
            print(f"  - {target_path}/screenshot.png")
            
    print("\n[*] Initializing analyzers...")
    html_analyzer = HTMLAnalyzer()
    html_analyzer.load_references(real_dir)
    
    visual_analyzer = VisualAnalyzer()
    visual_analyzer.load_references(real_dir)
    
    url_analyzer = URLAnalyzer()
    
    # Instantiate Risk Engine
    risk_engine = RiskEngine()
    
    results = []
    
    print("[*] Scanning suspicious targets...")
    for target_dir in sorted(os.listdir(suspicious_dir)):
        target_path = os.path.join(suspicious_dir, target_dir)
        if not os.path.isdir(target_path):
            continue
            
        html_file = os.path.join(target_path, "page.html")
        screenshot_file = os.path.join(target_path, "screenshot.png")
        
        if not os.path.exists(html_file) or not os.path.exists(screenshot_file):
            print(f"[!] Target {target_dir} is missing page.html or screenshot.png. Skipping.")
            continue
            
        print(f"\nAnalyzing: {target_dir}")
        print("-" * 30)
        
        # Read HTML
        with open(html_file, 'r', encoding='utf-8') as f:
            html_content = f.read()
            
        # A. HTML similarity matching
        html_res = html_analyzer.analyze(html_content)
        
        # B. Visual similarity matching
        visual_res = visual_analyzer.analyze(screenshot_file)
        
        # Find the reference brand with the highest combined similarity score
        best_brand = None
        max_combined = -1.0
        
        for brand in html_res["all_similarities"].keys():
            html_sim = html_res["all_similarities"][brand]
            vis_sim = visual_res["all_similarities"].get(brand, 0.0)
            combined = 0.5 * html_sim + 0.5 * vis_sim
            
            if combined > max_combined:
                max_combined = combined
                best_brand = brand
                
        # Extract matched values
        matched_html_sim = html_res["all_similarities"][best_brand]
        matched_vis_sim = visual_res["all_similarities"].get(best_brand, 0.0)
        
        # C. URL Risk heuristics
        simulated_url = DEMO_URLS.get(target_dir, f"http://{target_dir}.com/login")
        url_res = url_analyzer.analyze(simulated_url)
        url_risk_score = url_res["risk_score"]
        
        # D. Calculate Final Risk Score using Risk Engine
        evaluation = risk_engine.evaluate(
            html_similarity=matched_html_sim,
            visual_similarity=matched_vis_sim,
            url_risk=url_risk_score
        )
        
        target_results = {
            "target": target_dir,
            "brand_match": best_brand,
            "html_similarity": round(matched_html_sim, 4),
            "visual_similarity": round(matched_vis_sim, 4),
            "url_risk": round(url_risk_score, 4),
            "final_risk_score": evaluation["score"],
            "risk_level": evaluation["level"],
            "analysis_status": "completed"
        }
        results.append(target_results)
        
        # Print results for this target
        print(f"  Url Analyzed          : {simulated_url}")
        print(f"  Best Matching Brand   : {best_brand.upper()}")
        
        print("  HTML Similarity against each reference:")
        for brand, sim in sorted(html_res["all_similarities"].items(), key=lambda x: x[1], reverse=True):
            print(f"    - {brand.capitalize()}: {sim:.4f}")
            
        print("  Visual Similarity against each reference:")
        for brand, sim in sorted(visual_res["all_similarities"].items(), key=lambda x: x[1], reverse=True):
            print(f"    - {brand.capitalize()}: {sim:.4f}")
            
        print(f"  URL Risk Score        : {url_risk_score:.4f}")
        print(f"  Final Risk Score      : {evaluation['score']}%")
        print(f"  Final Risk Level      : {evaluation['level']}")
        
        # Print specific URL signals triggered
        signals_triggered = url_res["signals"]
        print(f"  Triggered URL Signals : {', '.join(signals_triggered) if signals_triggered else 'None'}")
        
    # Write to output.json
    output_path = "output.json"
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2)
        
    print("\n" + "=" * 60)
    print(f"Analysis completed successfully. Results written to {output_path}")
    print("=" * 60)

if __name__ == "__main__":
    main()
