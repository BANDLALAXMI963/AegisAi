"""
Simple URL Feature Extractor - No numpy/pandas dependency
Works with basic Python for quick deployment
"""

import re
from urllib.parse import urlparse

class URLFeatureExtractor:
    def __init__(self):
        # Phishing-related keywords
        self.suspicious_keywords = [
            'login', 'signin', 'verify', 'update', 'secure', 'bank',
            'account', 'password', 'credential', 'payment', 'transaction',
            'wire', 'transfer', 'invoice', 'bill', 'refund', 'claim',
            'reward', 'prize', 'winner', 'lottery', 'urgent', 'immediate',
            'suspended', 'blocked', 'limited', 'expire', 'click here',
            'confirm', 'validate', 'authenticate', 'unusual activity',
            'security', 'alert', 'warning', 'danger', 'hack', 'phishing'
        ]
    
    def extract_features(self, url):
        """Extract 7 key features from URL"""
        try:
            # Parse URL
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path.lower()
            query = parsed.query.lower()
            full_url = url.lower()
            
            # Feature 1: URL length
            url_length = len(url)
            
            # Feature 2: Number of dots
            num_dots = url.count('.')
            
            # Feature 3: Presence of @ symbol
            has_at_symbol = 1 if '@' in url else 0
            
            # Feature 4: Presence of https
            has_https = 1 if url.startswith('https://') else 0
            
            # Feature 5: Number of subdomains
            domain_parts = domain.split('.')
            if domain_parts[-1] in ['com', 'org', 'net', 'edu', 'gov']:
                num_subdomains = max(0, len(domain_parts) - 2)
            else:
                num_subdomains = max(0, len(domain_parts) - 1)
            
            # Feature 6: Count of special characters
            special_chars = ['@', '-', '_', '=', '?', '&', '%', '+', '#']
            count_special_chars = sum(url.count(char) for char in special_chars)
            
            # Feature 7: Suspicious keywords count
            suspicious_count = 0
            for keyword in self.suspicious_keywords:
                if keyword in full_url:
                    suspicious_count += full_url.count(keyword)
            
            return [url_length, num_dots, has_at_symbol, has_https, num_subdomains, count_special_chars, suspicious_count]
            
        except Exception as e:
            print(f"Error extracting features from {url}: {e}")
            # Return default features
            return [0, 0, 0, 0, 0, 0, 0]
    
    def get_feature_names(self):
        """Get the names of the extracted features"""
        return [
            'url_length',
            'num_dots', 
            'has_at_symbol',
            'has_https',
            'num_subdomains',
            'count_special_chars',
            'suspicious_count'
        ]
