import re
import numpy as np
from urllib.parse import urlparse

class URLFeatureExtractor:
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'verify', 'update', 'secure', 'bank',
            'account', 'password', 'credential', 'payment',
            'transaction', 'wire', 'transfer', 'invoice',
            'bill', 'refund', 'claim', 'reward', 'prize'
        ]

    def extract_features(self, url):
        """Extract features from URL for phishing detection"""
        try:
            # Parse URL
            parsed = urlparse(url)
            
            # Feature 1: URL length
            url_length = len(url)
            
            # Feature 2: Number of dots
            num_dots = url.count('.')
            
            # Feature 3: Presence of @
            has_at_symbol = 1 if '@' in url else 0
            
            # Feature 4: Presence of https
            has_https = 1 if parsed.scheme == 'https' else 0
            
            # Feature 5: Number of subdomains
            domain_parts = parsed.netloc.split('.')
            num_subdomains = max(0, len(domain_parts) - 2)
            
            # Feature 6: Count of special characters
            special_chars = '!@#$%^&*()_+-=[]{}|;:,.<>?'
            count_special_chars = sum(1 for char in url if char in special_chars)
            
            # Feature 7: Suspicious keywords count
            url_lower = url.lower()
            suspicious_count = sum(1 for keyword in self.suspicious_keywords if keyword in url_lower)
            
            # Return features as numerical array
            features = np.array([
                url_length,
                num_dots,
                has_at_symbol,
                has_https,
                num_subdomains,
                count_special_chars,
                suspicious_count
            ])
            
            return features
            
        except Exception as e:
            # Return default features if parsing fails
            return np.array([100, 3, 0, 0, 1, 5, 0])

    def get_feature_names(self):
        """Return feature names for reference"""
        return [
            'url_length',
            'num_dots',
            'has_at_symbol',
            'has_https',
            'num_subdomains',
            'count_special_chars',
            'suspicious_count'
        ]
