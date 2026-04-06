import os
import re
from PIL import Image
import pytesseract
import numpy as np
from collections import Counter

class ImageAnalyzer:
    def __init__(self):
        # Phishing-related keywords for text analysis
        self.phishing_keywords = [
            'login', 'signin', 'verify', 'update', 'secure', 'bank',
            'account', 'password', 'credential', 'payment', 'transaction',
            'wire', 'transfer', 'invoice', 'bill', 'refund', 'claim',
            'reward', 'prize', 'winner', 'lottery', 'urgent', 'immediate',
            'suspended', 'blocked', 'limited', 'expire', 'click here',
            'confirm', 'validate', 'authenticate', 'unusual activity',
            'security', 'alert', 'warning', 'danger', 'hack', 'phishing'
        ]
        
        # High-risk indicators
        self.high_risk_indicators = [
            'account suspended', 'verify your account', 'urgent action required',
            'your account has been limited', 'click here immediately',
            'security breach', 'unusual sign-in activity', 'verify identity',
            'account will be closed', 'payment required', 'wire transfer',
            'send money', 'bitcoin', 'cryptocurrency', 'wallet'
        ]

    def extract_text_from_image(self, image_path):
        """Extract text from image using OCR"""
        try:
            # Open image file
            image = Image.open(image_path)
            
            # Convert to RGB if necessary
            if image.mode != 'RGB':
                image = image.convert('RGB')
            
            # Extract text using pytesseract
            text = pytesseract.image_to_string(image)
            
            return text.lower().strip()
            
        except Exception as e:
            print(f"Error extracting text from image: {e}")
            return ""

    def analyze_text_for_phishing(self, text):
        """Analyze extracted text for phishing indicators"""
        if not text:
            return {
                'risk_score': 0,
                'threat_classification': 'Unknown',
                'detected_keywords': [],
                'high_risk_found': False
            }
        
        # Count phishing keywords
        detected_keywords = []
        keyword_count = 0
        
        for keyword in self.phishing_keywords:
            if keyword in text:
                count = text.count(keyword)
                keyword_count += count
                detected_keywords.extend([keyword] * count)
        
        # Check for high-risk indicators
        high_risk_found = False
        for indicator in self.high_risk_indicators:
            if indicator in text:
                high_risk_found = True
                keyword_count += 10  # Extra weight for high-risk indicators
                detected_keywords.append(indicator)
        
        # Calculate risk score (0-100)
        base_score = min(keyword_count * 5, 50)  # Base score from keywords
        
        # Additional risk factors
        text_length = len(text)
        urgency_words = ['urgent', 'immediate', 'now', 'quickly', 'asap']
        urgency_count = sum(1 for word in urgency_words if word in text)
        
        # Check for suspicious URLs in text
        url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
        urls_found = len(re.findall(url_pattern, text))
        
        # Check for email addresses
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails_found = len(re.findall(email_pattern, text))
        
        # Calculate final risk score
        additional_score = (urgency_count * 10) + (urls_found * 15) + (emails_found * 5)
        risk_score = min(base_score + additional_score, 100)
        
        # Determine threat classification
        if risk_score >= 70:
            threat_classification = 'High Risk Phishing'
        elif risk_score >= 40:
            threat_classification = 'Suspicious'
        elif risk_score >= 20:
            threat_classification = 'Potentially Risky'
        else:
            threat_classification = 'Low Risk'
        
        return {
            'risk_score': risk_score,
            'threat_classification': threat_classification,
            'detected_keywords': list(set(detected_keywords)),
            'high_risk_found': high_risk_found,
            'text_length': text_length,
            'urls_found': urls_found,
            'emails_found': emails_found,
            'urgency_indicators': urgency_count
        }

    def analyze_image(self, image_path):
        """Main function to analyze image for phishing threats"""
        try:
            # Extract text from image
            extracted_text = self.extract_text_from_image(image_path)
            
            if not extracted_text:
                return {
                    'success': False,
                    'error': 'No text could be extracted from the image',
                    'risk_score': 0,
                    'threat_classification': 'Unknown'
                }
            
            # Analyze text for phishing indicators
            analysis_result = self.analyze_text_for_phishing(extracted_text)
            
            # Add additional metadata
            analysis_result.update({
                'success': True,
                'extracted_text_length': len(extracted_text),
                'extracted_text_preview': extracted_text[:200] + '...' if len(extracted_text) > 200 else extracted_text
            })
            
            return analysis_result
            
        except Exception as e:
            return {
                'success': False,
                'error': f'Image analysis failed: {str(e)}',
                'risk_score': 0,
                'threat_classification': 'Unknown'
            }

    def get_detailed_report(self, image_path):
        """Generate detailed analysis report"""
        result = self.analyze_image(image_path)
        
        if not result['success']:
            return result
        
        # Add keyword frequency analysis
        if 'detected_keywords' in result:
            keyword_freq = Counter(result['detected_keywords'])
            result['keyword_frequency'] = dict(keyword_freq.most_common(10))
        
        # Add recommendations based on risk level
        risk_score = result['risk_score']
        if risk_score >= 70:
            result['recommendation'] = 'HIGH RISK: This appears to be a phishing attempt. Do not click any links or provide any information.'
        elif risk_score >= 40:
            result['recommendation'] = 'SUSPICIOUS: Exercise caution. Verify the source through official channels before taking any action.'
        elif risk_score >= 20:
            result['recommendation'] = 'POTENTIALLY RISKY: Be careful and double-check the legitimacy of this content.'
        else:
            result['recommendation'] = 'LOW RISK: This content appears to be safe, but always remain vigilant.'
        
        return result

# Helper function to check if required dependencies are available
def check_dependencies():
    """Check if OCR dependencies are available"""
    try:
        import pytesseract
        from PIL import Image
        return True
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print("Please install required packages:")
        print("pip install pytesseract pillow")
        print("Also install Tesseract OCR from: https://github.com/tesseract-ocr/tesseract")
        return False

# Example usage
if __name__ == "__main__":
    if check_dependencies():
        analyzer = ImageAnalyzer()
        
        # Test with an image file
        image_path = "test_screenshot.png"
        if os.path.exists(image_path):
            result = analyzer.get_detailed_report(image_path)
            print("Image Analysis Results:")
            print(f"Risk Score: {result.get('risk_score', 0)}")
            print(f"Threat Classification: {result.get('threat_classification', 'Unknown')}")
            print(f"Recommendation: {result.get('recommendation', 'No recommendation')}")
        else:
            print(f"Test image not found: {image_path}")
    else:
        print("Please install required dependencies before using the image analyzer.")
