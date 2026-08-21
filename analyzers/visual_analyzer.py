import os
import numpy as np
from PIL import Image

class VisualAnalyzer:
    """
    Analyzes visual similarity between website screenshots.
    
    Design details:
    - Default comparison is a lightweight pixel-wise RMSE metric using Pillow and NumPy.
    - Designed with clear hooks for extension to advanced computer-vision/deep learning models
      (e.g., Siamese CNN networks, ResNet embeddings, perceptual hashing) without modifying 
      the pipeline orchestration.
    """
    def __init__(self, target_size=(256, 256)):
        self.target_size = target_size
        self.reference_images = {}
        
        # NOTE FOR FUTURE DEEP LEARNING MODEL EXTENSION:
        # Load CNN / Siamese model weights here, e.g.:
        # self.model = load_model('models/siamese_weights.pth')
        
    def load_references(self, real_dataset_path):
        """
        Loads and pre-processes all reference brand screenshots.
        """
        for brand_name in os.listdir(real_dataset_path):
            brand_dir = os.path.join(real_dataset_path, brand_name)
            if not os.path.isdir(brand_dir):
                continue
                
            img_path = os.path.join(brand_dir, "screenshot.png")
            if not os.path.exists(img_path):
                continue
                
            try:
                img = Image.open(img_path).convert('RGB')
                # Pre-resize reference images to save computation time
                img_resized = img.resize(self.target_size)
                self.reference_images[brand_name] = img_resized
            except Exception as e:
                print(f"Error loading reference image for {brand_name}: {e}")
                
    def calculate_similarity(self, img1, img2):
        """
        Computes the visual similarity score between two images.
        
        Default prototype method:
        - Resize images to target size.
        - Normalize pixels to [0, 1].
        - Compute RMSE (Root Mean Squared Error).
        - Convert RMSE to a similarity metric: Similarity = 1.0 - RMSE.
        
        NOTE FOR FUTURE DEEP LEARNING MODEL EXTENSION:
        To replace this with a Siamese or CNN model:
        1. Extract feature embeddings:
           feat1 = self.model(preprocess(img1))
           feat2 = self.model(preprocess(img2))
        2. Calculate cosine similarity or Euclidean distance between feat1 and feat2.
        3. Map distance to a [0, 1] range.
        """
        # Ensure images are in RGB and resized
        img1_resized = img1.convert('RGB').resize(self.target_size)
        img2_resized = img2.convert('RGB').resize(self.target_size)
        
        # Convert to numpy arrays and normalize
        arr1 = np.array(img1_resized, dtype=np.float32) / 255.0
        arr2 = np.array(img2_resized, dtype=np.float32) / 255.0
        
        # Root Mean Squared Error (RMSE)
        mse = np.mean((arr1 - arr2) ** 2)
        rmse = np.sqrt(mse)
        
        # Normalize to 0-1 similarity score
        similarity = float(max(0.0, 1.0 - rmse))
        return similarity

    def analyze(self, suspicious_image_path):
        """
        Compares a suspicious page screenshot against all reference screenshots.
        Returns the best matching brand, the highest similarity score, and individual scores.
        """
        if not self.reference_images:
            raise ValueError("No reference screenshots loaded. Call load_references() first.")
            
        try:
            suspicious_img = Image.open(suspicious_image_path)
        except Exception as e:
            raise IOError(f"Could not open suspicious screenshot at {suspicious_image_path}: {e}")
            
        similarities = {}
        best_match_brand = None
        max_similarity = 0.0
        
        for brand_name, ref_img in self.reference_images.items():
            sim = self.calculate_similarity(suspicious_img, ref_img)
            similarities[brand_name] = sim
            
            if sim > max_similarity:
                max_similarity = sim
                best_match_brand = brand_name
                
        if best_match_brand is None and self.reference_images:
            best_match_brand = list(self.reference_images.keys())[0]
            
        return {
            "best_match_brand": best_match_brand,
            "similarity_score": max_similarity,
            "all_similarities": similarities
        }
