import sys
from analyzers.url_analyzer import URLAnalyzer

def print_separator():
    print("-" * 50)

def main():
    print("=" * 60)
    print("URL SECURITY HEURISTICS ANALYSIS REPORT")
    print("=" * 60)
    print("[*] Disclaimer: Heuristic signals do NOT prove a website is phishing on their own.")
    print("    They are supporting indicators to assess overall threat probabilities.")
    print("=" * 60)

    # 1. Instantiate URL Analyzer with default weights
    analyzer = URLAnalyzer()
    
    # Print configuration details
    print("[*] Transparent Weight Settings:")
    for signal, weight in analyzer.weights.items():
        print(f"  - {signal.ljust(20)}: {weight * 100:.1f}%")
    print_separator()

    # 2. Define safe test cases (safe simulation URLs only)
    test_urls = [
        # Legitimate URLs (Expected LOW risk)
        "https://accounts.google.com/signin",
        "https://www.paypal.com/signin",
        "https://login.microsoftonline.com/oauth2",
        
        # Heuristically suspicious URLs (Expected HIGH risk)
        "http://secure-google-login-verification.com/login.html",
        "http://paypal-security-update.net/login.php",
        "http://192.168.1.1:8080/secure/update.php",
        "https://www.pаypаl.com/signin", # Homograph attack (uses Cyrillic 'а')
        "http://login.paypal.com.secure-update.xyz/login.exe" # Stacked TLD + executable file path
    ]

    for url in test_urls:
        print(f"\nURL: {url}")
        print_separator()
        
        try:
            result = analyzer.analyze(url)
            print(f"URL Risk Score: {result['url_risk']:.4f}")
            print(f"Triggered Heuristic Signals:")
            if result['signals']:
                for signal in result['signals']:
                    print(f"  [!] {signal}")
            else:
                print("  [✓] No suspicious heuristics detected.")
        except Exception as e:
            print(f"[!] Error analyzing URL: {e}")
            
    print("\n" + "=" * 60)
    print("CONFIGURABILITY TEST")
    print("=" * 60)
    
    # Instantiate with highly biased custom weights (e.g., HTTPS is 100% of risk)
    custom_weights = {
        "https": 1.0,
        "length": 0.0,
        "dots": 0.0,
        "hyphens": 0.0,
        "ip": 0.0,
        "special_chars": 0.0,
        "subdomains": 0.0,
        "keywords": 0.0,
        "brand_mismatch": 0.0,
        "suspicious_patterns": 0.0
    }
    
    custom_analyzer = URLAnalyzer(weights=custom_weights)
    print("[*] Configured a custom analyzer where HTTPS represents 100% of risk.")
    
    # Test HTTP URL
    http_url = "http://google.com"
    http_result = custom_analyzer.analyze(http_url)
    print(f"Testing HTTP URL: {http_url} -> Risk: {http_result['url_risk']:.2f}")
    
    # Test HTTPS URL
    https_url = "https://google.com"
    https_result = custom_analyzer.analyze(https_url)
    print(f"Testing HTTPS URL: {https_url} -> Risk: {https_result['url_risk']:.2f}")

if __name__ == "__main__":
    main()
