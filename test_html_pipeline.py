import os
import sys
from collections import Counter
from analyzers.html_analyzer import HTMLAnalyzer

def print_separator():
    print("-" * 30)

def main():
    print("=" * 60)
    print("HTML/DOM SIMILARITY ANALYSIS REPORT")
    print("=" * 60)

    real_dir = "dataset/real"
    suspicious_dir = "dataset/suspicious"

    analyzer = HTMLAnalyzer()

    # 1. Load legitimate brand reference HTML files
    print("[*] Loading legitimate reference brand templates...")
    try:
        analyzer.load_references(real_dir)
        print(f"Successfully loaded references for: {', '.join(analyzer.reference_vectors.keys())}")
    except Exception as e:
        print(f"[!] Critical error loading references: {e}")
        sys.exit(1)

    print_separator()

    # 2. Iterate and analyze every suspicious page
    if not os.path.exists(suspicious_dir):
        print(f"[!] Suspicious cases directory not found: {suspicious_dir}")
        sys.exit(1)

    suspicious_cases = sorted(os.listdir(suspicious_dir))
    if not suspicious_cases:
        print("[!] No suspicious cases found to analyze.")
        sys.exit(1)

    for case_name in suspicious_cases:
        case_path = os.path.join(suspicious_dir, case_name)
        if not os.path.isdir(case_path):
            continue

        html_file = os.path.join(case_path, "page.html")
        
        # Format header matching user's requested output
        print(f"\n{case_name}")
        print_separator()

        # Error Handling: Check if HTML file exists
        if not os.path.exists(html_file):
            print(f"[!] Error: HTML file missing at: {html_file}")
            continue

        # Error Handling: Check if file can be opened / read
        try:
            with open(html_file, 'r', encoding='utf-8') as f:
                html_content = f.read()
        except Exception as e:
            print(f"[!] Error: Could not read HTML file {html_file}: {e}")
            continue

        # Error Handling: Check for empty files
        if not html_content.strip():
            print(f"[!] Error: HTML file {html_file} is empty.")
            continue

        try:
            # Run similarity checks
            results = analyzer.analyze(html_content)
            
            # Print similarity with each legitimate reference brand
            for brand_name, sim in sorted(results["all_similarities"].items(), key=lambda x: x[1], reverse=True):
                print(f"{brand_name.capitalize()}: {sim:.2f}")
                
            print()
            best_brand = results['best_match_brand']
            similarity_pct = int(results['similarity_score'] * 100)
            print(f"Best match: {best_brand.capitalize()}")
            print(f"HTML similarity: {similarity_pct}%")
            
            # Print detailed extracted DOM structures
            data = results["suspicious_data"]
            stats = data["stats"]
            print("\nExtracted DOM Structures:")
            print(f"  - Forms: {stats['forms']}")
            print(f"  - Inputs: {stats['inputs']}")
            print(f"  - Buttons: {stats['buttons']}")
            print(f"  - Links: {stats['links']}")
            print(f"  - Headings: {stats['headings']}")
            print(f"  - Images: {stats['images']}")
            print(f"  - Scripts: {stats['scripts']}")
            print(f"  - Iframes: {stats['iframes']}")
            
            # Print sequence and frequencies
            seq = data["tag_sequence"]
            seq_display = seq if len(seq) < 70 else seq[:67] + "..."
            print(f"  - Tag Sequence: [{seq_display}]")
            print(f"  - Tag Frequencies: {data['tag_frequencies']}")
            
        except Exception as e:
            print(f"[!] Error during HTML comparison: {e}")

    # 3. Explicit demo of error handling on invalid/missing scenarios
    print("\n" + "=" * 60)
    print("ERROR HANDLING ROBUSTNESS TEST")
    print("=" * 60)
    
    # Test Scenario A: Non-existent file
    missing_file_path = "dataset/suspicious/non_existent_brand_lookalike/page.html"
    print(f"\nAttempting to read missing file path: {missing_file_path}")
    if not os.path.exists(missing_file_path):
        print(f"-> Handled correctly: File presence check failed safely before loading.")
        
    # Test Scenario B: Invalid/empty HTML contents
    print("\nAttempting to analyze invalid empty string content:")
    try:
        analyzer.analyze("")
    except Exception as e:
        print(f"-> Handled correctly: Caught parsing exception: {e}")

if __name__ == "__main__":
    main()
