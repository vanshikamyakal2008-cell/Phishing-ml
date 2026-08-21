class RiskEngine:
    """
    Transparent weighted scoring risk engine for phishing/brand-lookalike detection.
    Combines structural HTML similarity, visual layout similarity, and URL heuristics.
    """
    def __init__(self, weights=None):
        # Default weights configuration
        self.weights = weights or {
            "html": 0.45,
            "visual": 0.40,
            "url": 0.15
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

    def calculate_risk_score(self, html_similarity, visual_similarity, url_risk):
        """
        Calculates final risk score between 0 and 100.
        
        Args:
            html_similarity (float): Cosine similarity score [0.0 - 1.0]
            visual_similarity (float): Visual similarity score [0.0 - 1.0]
            url_risk (float): Heuristic URL risk score [0.0 - 1.0]
            
        Returns:
            float: Risk score between 0.0 and 100.0
        """
        raw_score = (
            self.weights["html"] * html_similarity +
            self.weights["visual"] * visual_similarity +
            self.weights["url"] * url_risk
        )
        # Convert to percentage and clamp to [0.0, 100.0]
        score_percent = float(max(0.0, min(100.0, raw_score * 100.0)))
        return round(score_percent, 2)

    def determine_risk_level(self, score):
        """
        Maps a 0-100 score to risk levels:
        0 - 30   = LOW
        31 - 60  = MEDIUM
        61 - 80  = HIGH
        81 - 100 = CRITICAL
        """
        if score <= 30.0:
            return "LOW"
        elif score <= 60.0:
            return "MEDIUM"
        elif score <= 80.0:
            return "HIGH"
        else:
            return "CRITICAL"
            
    def evaluate(self, html_similarity, visual_similarity, url_risk):
        """
        Wrapper that computes the final score and determines the risk level.
        """
        score = self.calculate_risk_score(html_similarity, visual_similarity, url_risk)
        level = self.determine_risk_level(score)
        return {
            "score": score,
            "level": level
        }
