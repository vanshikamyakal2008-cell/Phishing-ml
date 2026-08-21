import os
from collections import Counter
from bs4 import BeautifulSoup
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

class HTMLAnalyzer:
    """
    Analyzes structural HTML similarity of web pages using BeautifulSoup tag sequence 
    extraction and scikit-learn TF-IDF + Cosine Similarity.
    """
    def __init__(self, n_gram_range=(1, 3)):
        self.vectorizer = TfidfVectorizer(token_pattern=r'(?u)\b\w+\b', ngram_range=n_gram_range)
        self.reference_tag_sequences = {}
        self.reference_features = {}
        self.reference_vectors = {}

    def extract_structure(self, html_content):
        """
        Parses HTML and extracts tag sequence, tag frequencies, and key element counts.
        """
        if not html_content or not isinstance(html_content, str):
            raise ValueError("HTML content must be a non-empty string.")
            
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
        except Exception as e:
            raise ValueError(f"Failed to parse HTML with BeautifulSoup: {e}")
        
        # Extract tag sequence
        tags = [tag.name for tag in soup.find_all() if tag.name]
        tag_sequence_str = " ".join(tags)
        
        # Extract tag frequencies
        tag_frequencies = dict(Counter(tags))
        
        # Extract counts of specific key element types
        stats = {
            "html_tags": len(tags),
            "forms": len(soup.find_all('form')),
            "inputs": len(soup.find_all('input')),
            "buttons": len(soup.find_all('button')),
            "links": len(soup.find_all('a')),
            "headings": len(soup.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6'])),
            "images": len(soup.find_all('img')),
            "scripts": len(soup.find_all('script')),
            "iframes": len(soup.find_all('iframe'))
        }
        
        return {
            "tag_sequence": tag_sequence_str,
            "tag_frequencies": tag_frequencies,
            "stats": stats
        }

    def load_references(self, real_dataset_path):
        """
        Loads reference brand HTML files, extracts their tag structures, 
        and fits the TF-IDF Vectorizer.
        """
        if not os.path.exists(real_dataset_path):
            raise FileNotFoundError(f"Legitimate references directory not found: {real_dataset_path}")
            
        raw_sequences = []
        self.reference_features = {}
        
        for brand_name in os.listdir(real_dataset_path):
            brand_dir = os.path.join(real_dataset_path, brand_name)
            if not os.path.isdir(brand_dir):
                continue
                
            html_file = os.path.join(brand_dir, "page.html")
            if not os.path.exists(html_file):
                print(f"[!] Reference HTML file missing for brand '{brand_name}' at: {html_file}")
                continue
                
            try:
                with open(html_file, 'r', encoding='utf-8') as f:
                    html_content = f.read()
                    
                parsed_data = self.extract_structure(html_content)
                raw_sequences.append(parsed_data["tag_sequence"])
                self.reference_tag_sequences[brand_name] = parsed_data["tag_sequence"]
                self.reference_features[brand_name] = parsed_data
            except Exception as e:
                print(f"[!] Failed to load reference '{brand_name}' due to error: {e}")
                continue
            
        if not raw_sequences:
            raise ValueError(f"No valid reference brand HTML pages could be loaded from {real_dataset_path}")
            
        # Fit vectorizer and calculate vectors for each reference
        self.vectorizer.fit(raw_sequences)
        for brand_name, seq in self.reference_tag_sequences.items():
            self.reference_vectors[brand_name] = self.vectorizer.transform([seq])
            
    def analyze(self, suspicious_html_content):
        """
        Compares suspicious HTML content against all loaded reference brand pages.
        Returns:
            - best_match_brand: name of the highest matching reference brand
            - similarity_score: similarity score between 0 and 1
            - suspicious_data: extracted structure details of the suspicious page
            - all_similarities: dict mapping brand names to similarity scores
        """
        if not self.reference_vectors:
            raise ValueError("No references loaded. Call load_references() first.")
            
        try:
            suspicious_data = self.extract_structure(suspicious_html_content)
        except Exception as e:
            raise ValueError(f"Failed to analyze HTML content due to parsing error: {e}")
            
        suspicious_vector = self.vectorizer.transform([suspicious_data["tag_sequence"]])
        
        similarities = {}
        best_match_brand = None
        max_similarity = -1.0
        
        for brand_name, ref_vector in self.reference_vectors.items():
            # Calculate cosine similarity
            sim = cosine_similarity(suspicious_vector, ref_vector)[0][0]
            # Normalize and handle precision boundaries
            sim = float(max(0.0, min(1.0, sim)))
            similarities[brand_name] = sim
            
            if sim > max_similarity:
                max_similarity = sim
                best_match_brand = brand_name
                
        return {
            "best_match_brand": best_match_brand,
            "similarity_score": max_similarity,
            "suspicious_data": suspicious_data,
            "all_similarities": similarities
        }
