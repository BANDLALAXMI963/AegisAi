"""
Test script for AegisAI Backend API
Demonstrates the complete workflow: registration → login → URL analysis → history
"""

import requests
import json
import time

# Base URL
BASE_URL = "http://localhost:5000"

def test_backend_workflow():
    """Test complete backend workflow"""
    
    print("🧪 Testing AegisAI Backend Workflow")
    print("=" * 50)
    
    # Test 1: Health Check
    print("\n1️⃣ Testing Health Check...")
    try:
        response = requests.get(f"{BASE_URL}/api/health")
        if response.status_code == 200:
            print("✅ Health check passed")
            print(f"   Status: {response.json()['status']}")
            print(f"   Model Loaded: {response.json()['model_loaded']}")
        else:
            print("❌ Health check failed")
            return
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to server. Please start the backend first:")
        print("   python backend_complete.py")
        return
    
    # Test 2: User Registration
    print("\n2️⃣ Testing User Registration...")
    register_data = {
        "username": "testuser",
        "email": "test@example.com",
        "password": "testpass123"
    }
    
    response = requests.post(f"{BASE_URL}/api/register", json=register_data)
    if response.status_code == 201:
        print("✅ Registration successful")
        user_data = response.json()['user']
        print(f"   User ID: {user_data['id']}")
        print(f"   Username: {user_data['username']}")
    elif response.status_code == 409:
        print("ℹ️ User already exists (continuing with login)")
    else:
        print(f"❌ Registration failed: {response.json().get('error')}")
        return
    
    # Test 3: User Login
    print("\n3️⃣ Testing User Login...")
    login_data = {
        "username": "testuser",
        "password": "testpass123"
    }
    
    response = requests.post(f"{BASE_URL}/api/login", json=login_data)
    if response.status_code == 200:
        print("✅ Login successful")
        print(f"   Welcome: {response.json()['user']['username']}")
    else:
        print(f"❌ Login failed: {response.json().get('error')}")
        return
    
    # Test 4: URL Analysis (Legitimate)
    print("\n4️⃣ Testing URL Analysis (Legitimate URL)...")
    url_data = {
        "url": "https://www.google.com"
    }
    
    response = requests.post(f"{BASE_URL}/api/analyze-url", json=url_data)
    if response.status_code == 200:
        result = response.json()
        print("✅ URL analysis completed")
        print(f"   URL: {result['url']}")
        print(f"   Prediction: {result['prediction']}")
        print(f"   Confidence: {result['confidence']}")
        print(f"   Risk Score: {result['risk_score']}")
        print(f"   Processing Time: {result['processing_time']}s")
    else:
        print(f"❌ URL analysis failed: {response.json().get('error')}")
    
    # Test 5: URL Analysis (Phishing)
    print("\n5️⃣ Testing URL Analysis (Suspicious URL)...")
    url_data = {
        "url": "http://secure-login-facebook.com"
    }
    
    response = requests.post(f"{BASE_URL}/api/analyze-url", json=url_data)
    if response.status_code == 200:
        result = response.json()
        print("✅ URL analysis completed")
        print(f"   URL: {result['url']}")
        print(f"   Prediction: {result['prediction']}")
        print(f"   Confidence: {result['confidence']}")
        print(f"   Risk Score: {result['risk_score']}")
        print(f"   Processing Time: {result['processing_time']}s")
        print(f"   Features: {result['features']}")
    else:
        print(f"❌ URL analysis failed: {response.json().get('error')}")
    
    # Test 6: Get Scan History
    print("\n6️⃣ Testing Scan History...")
    response = requests.get(f"{BASE_URL}/api/history")
    if response.status_code == 200:
        result = response.json()
        print("✅ History retrieved successfully")
        print(f"   Total Scans: {result['statistics']['total_scans']}")
        print(f"   Phishing Detected: {result['statistics']['phishing_detected']}")
        print(f"   Safe URLs: {result['statistics']['safe_urls']}")
        
        if result['history']:
            print("   Recent Scans:")
            for scan in result['history'][:3]:
                print(f"     - {scan['input_value']} → {scan['prediction']} ({scan['risk_score']}%)")
    else:
        print(f"❌ History retrieval failed: {response.json().get('error')}")
    
    # Test 7: Dashboard Stats
    print("\n7️⃣ Testing Dashboard Statistics...")
    response = requests.get(f"{BASE_URL}/api/dashboard-stats")
    if response.status_code == 200:
        result = response.json()
        print("✅ Dashboard stats retrieved")
        stats = result['statistics']
        print(f"   Total Scans: {stats['total_scans']}")
        print(f"   Phishing: {stats['phishing_detected']}")
        print(f"   Safe: {stats['safe_urls']}")
    else:
        print(f"❌ Dashboard stats failed: {response.json().get('error')}")
    
    # Test 8: Logout
    print("\n8️⃣ Testing Logout...")
    response = requests.post(f"{BASE_URL}/api/logout")
    if response.status_code == 200:
        print("✅ Logout successful")
    else:
        print(f"❌ Logout failed: {response.json().get('error')}")
    
    print("\n🎉 Backend workflow test completed!")
    print("=" * 50)

def test_feature_extraction():
    """Test feature extraction directly"""
    print("\n🔍 Testing Feature Extraction Directly")
    print("=" * 40)
    
    from utils.feature_extractor import URLFeatureExtractor
    
    extractor = URLFeatureExtractor()
    
    test_urls = [
        "https://www.google.com",
        "http://secure-login-facebook.com",
        "http://192.168.1.1/bank-login",
        "https://github.com/user/repo"
    ]
    
    for url in test_urls:
        try:
            features = extractor.extract_features(url)
            print(f"\nURL: {url}")
            print(f"Features: {features}")
            print(f"Feature Names: {extractor.get_feature_names()}")
        except Exception as e:
            print(f"❌ Error extracting features from {url}: {e}")

def test_image_analysis():
    """Test image analysis (if sample image exists)"""
    print("\n🖼️ Testing Image Analysis")
    print("=" * 30)
    
    from utils.image_analyzer import ImageAnalyzer
    
    analyzer = ImageAnalyzer()
    
    # Check if we can run dependency check
    try:
        if analyzer.check_dependencies():
            print("✅ OCR dependencies are available")
        else:
            print("❌ OCR dependencies missing")
            print("   Install with: pip install pytesseract pillow")
            print("   And install Tesseract OCR from: https://github.com/tesseract-ocr/tesseract")
    except:
        print("ℹ️ OCR dependency check completed")

if __name__ == "__main__":
    print("🚀 AegisAI Backend Testing Suite")
    print("=" * 50)
    
    # Test backend workflow
    test_backend_workflow()
    
    # Test feature extraction
    test_feature_extraction()
    
    # Test image analysis
    test_image_analysis()
    
    print("\n📝 Testing Instructions:")
    print("1. Make sure the backend is running: python backend_complete.py")
    print("2. Make sure the ML model is trained: python train_model.py")
    print("3. Run this test script: python test_backend.py")
    print("\n🔗 API Endpoints:")
    print("- POST /api/register - User registration")
    print("- POST /api/login - User login")
    print("- POST /api/logout - User logout")
    print("- POST /api/analyze-url - URL analysis")
    print("- POST /api/analyze-image - Image analysis")
    print("- GET /api/history - Scan history")
    print("- GET /api/dashboard-stats - Dashboard statistics")
    print("- GET /api/health - Health check")
