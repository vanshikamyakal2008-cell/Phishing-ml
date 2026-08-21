import re
from urllib.parse import urlparse

class URLAnalyzer:
    """
    Heuristics-based URL analyzer to extract security signals.
    
    Disclaimer: Heuristic signals do NOT prove a website is phishing on their own.
    They are supporting indicators to assess the overall probability of malicious intent.
    """
    def __init__(self, brand_domains=None, weights=None):
        # Map brand names to their legitimate domain(s) for brand mismatch checks
        self.brand_domains = brand_domains or {
            "google": "google.com",
            "paypal": "paypal.com",
            "microsoft": "microsoft.com"
        }
        self.suspicious_keywords = [
            'login', 'verify', 'update', 'secure', 'bank', 'signin', 
            'account', 'banking', 'credential', 'support', 'billing', 
            'service', 'free', 'gift', 'bonus', 'claim', 'refund', 'confirm'
        ]
        
        # Heuristics weights mapping to final score. Customizable via constructor.
        self.weights = weights or {
            "https": 0.10,
            "length": 0.10,
            "dots": 0.10,
            "hyphens": 0.05,
            "ip": 0.15,
            "special_chars": 0.10,
            "subdomains": 0.05,
            "keywords": 0.10,
            "brand_mismatch": 0.15,
            "suspicious_patterns": 0.10
        }
        self._normalize_weights()

    def _normalize_weights(self):
        """
        Ensure weights sum to 1.0. If not, normalize them.
        """
        total = sum(self.weights.values())
        if total == 0:
            raise ValueError("Sum of weights cannot be zero.")
        for key in self.weights:
            self.weights[key] = self.weights[key] / total

    def _clean_url(self, url):
        # Ensure scheme is present for urlparse to succeed
        if not url.startswith(('http://', 'https://')):
            return 'http://' + url
        return url

    def analyze(self, url):
        """
        Analyzes a URL and computes a heuristic risk score between 0.0 (safe) and 1.0 (high risk).
        Returns a structured dictionary with:
            - url_risk: float
            - signals: list of string descriptions of triggered heuristics
        """
        cleaned_url = self._clean_url(url)
        parsed = urlparse(cleaned_url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full_url = cleaned_url.lower()
        
        triggered_signals = []
        
        # 1. HTTPS Presence (Lack of HTTPS is a signal)
        has_https = parsed.scheme == 'https'
        https_risk = 0.0
        if not has_https:
            https_risk = 1.0
            triggered_signals.append("Missing HTTPS (HTTP protocol)")
        
        # 2. URL Length
        # URLs longer than 75 characters are statistically suspicious
        url_len = len(cleaned_url)
        length_risk = float(min(1.0, max(0.0, (url_len - 35) / 65.0)))
        if url_len > 75:
            triggered_signals.append(f"Excessive URL length ({url_len} characters)")
        
        # 3. Dots Count
        dot_count = domain.count('.')
        dots_risk = float(min(1.0, max(0.0, (dot_count - 2) / 3.0)))
        if dot_count > 2:
            triggered_signals.append(f"High number of dots in domain ({dot_count} dots)")
        
        # 4. Hyphens Count
        hyphen_count = domain.count('-')
        hyphens_risk = float(min(1.0, hyphen_count / 3.0))
        if hyphen_count > 1:
            triggered_signals.append(f"Multiple hyphens in domain ({hyphen_count} hyphens)")
        
        # 5. IP Address presence
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        # Handle port stripping if present
        domain_without_port = domain.split(':')[0]
        is_ip = bool(re.match(ip_pattern, domain_without_port))
        ip_risk = 0.0
        if is_ip:
            ip_risk = 1.0
            triggered_signals.append(f"Uses IP address instead of domain name ({domain_without_port})")
        
        # 6. Suspicious characters
        has_at = '@' in domain or '@' in path
        non_ascii = len(cleaned_url) != len(cleaned_url.encode('ascii', 'ignore'))
        special_char_risk = 0.0
        if has_at:
            special_char_risk = 0.5
            triggered_signals.append("Contains '@' symbol (redirection trick)")
        if non_ascii:
            special_char_risk = 1.0 if special_char_risk == 0 else 0.75
            triggered_signals.append("Contains non-ASCII Unicode characters (homograph attack risk)")
        
        # 7. Subdomains count
        parts = domain_without_port.split('.')
        subdomain_count = max(0, len(parts) - 2)
        subdomains_risk = float(min(1.0, subdomain_count / 3.0))
        if subdomain_count > 1:
            triggered_signals.append(f"High subdomain count ({subdomain_count} subdomains)")
        
        # 8. Suspicious login-related keywords
        keyword_hits = []
        for kw in self.suspicious_keywords:
            if kw in full_url:
                keyword_hits.append(kw)
        keywords_risk = float(min(1.0, len(keyword_hits) / 3.0))
        if keyword_hits:
            triggered_signals.append(f"Suspicious login-related keywords: {', '.join(keyword_hits)}")
        
        # 9. Brand Name Mismatch
        brand_mismatch_detected = False
        mismatched_brand = None
        
        for brand_name, official_domain in self.brand_domains.items():
            if brand_name in domain:
                if domain_without_port != official_domain and not domain_without_port.endswith('.' + official_domain):
                    brand_mismatch_detected = True
                    mismatched_brand = brand_name
                    break
                    
        brand_mismatch_risk = 0.0
        if brand_mismatch_detected:
            brand_mismatch_risk = 1.0
            triggered_signals.append(f"Brand name mismatch (contains '{mismatched_brand}' but domain is not {official_domain})")
            
        # 10. Suspicious URL Patterns (e.g., ports, double extensions, executable paths, TLD stacks)
        suspicious_patterns_risk = 0.0
        detected_patterns = []
        
        # Custom non-standard ports
        if ':' in domain:
            port = domain.split(':')[-1]
            if port not in ['80', '443']:
                detected_patterns.append(f"Non-standard port ({port})")
                
        # Stacked TLDs (e.g. .com.co, .net.org)
        if re.search(r'\.(com|net|org|gov|edu|co|info|biz|xyz)\.(com|net|org|info|xyz|cn|cc)', domain):
            detected_patterns.append("Stacked/Double TLD suffixes")
            
        # Path containing executable or script extensions
        if re.search(r'\.(exe|scr|bat|pif|cmd|zip|tar)$', path):
            detected_patterns.append("Executable file path extension")
            
        if detected_patterns:
            suspicious_patterns_risk = 1.0
            triggered_signals.append(f"Suspicious URL pattern: {', '.join(detected_patterns)}")
            
        # Calculate overall weighted score
        total_risk = (
            self.weights["https"] * https_risk +
            self.weights["length"] * length_risk +
            self.weights["dots"] * dots_risk +
            self.weights["hyphens"] * hyphens_risk +
            self.weights["ip"] * ip_risk +
            self.weights["special_chars"] * special_char_risk +
            self.weights["subdomains"] * subdomains_risk +
            self.weights["keywords"] * keywords_risk +
            self.weights["brand_mismatch"] * brand_mismatch_risk +
            self.weights["suspicious_patterns"] * suspicious_patterns_risk
        )
        
        normalized_risk = float(max(0.0, min(1.0, total_risk)))
        
        # Return exact dictionary required by user + backward compatibility keys
        return {
            "url_risk": round(normalized_risk, 4),
            "signals": triggered_signals,
            # Backward compatibility fields:
            "risk_score": round(normalized_risk, 4),
            "raw_signals": {
                "has_https": has_https,
                "url_length": url_len,
                "dot_count": dot_count,
                "hyphen_count": hyphen_count,
                "is_ip_address": is_ip,
                "has_at_symbol": has_at,
                "has_non_ascii": non_ascii,
                "subdomain_count": subdomain_count,
                "keyword_hits": len(keyword_hits),
                "brand_mismatch_detected": brand_mismatch_detected,
                "mismatched_brand": mismatched_brand
            }
        }
