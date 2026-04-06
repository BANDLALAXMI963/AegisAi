"""
Standalone AegisAI Flask Application
No external dependencies except basic Flask packages
"""

from flask import Flask, render_template, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import time
import re

# Initialize Flask App
app = Flask(__name__)
app.secret_key = 'aegisai-secret-key-change-in-production'

# Simple in-memory database (for demo)
users = {}
scan_history = {}

# Simple URL Feature Extractor
class URLFeatureExtractor:
    def __init__(self):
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
            url_lower = url.lower()
            
            # Feature 1: URL length
            url_length = len(url)
            
            # Feature 2: Number of dots
            num_dots = url.count('.')
            
            # Feature 3: Presence of @ symbol
            has_at_symbol = 1 if '@' in url else 0
            
            # Feature 4: Presence of https
            has_https = 1 if url.startswith('https://') else 0
            
            # Feature 5: Number of subdomains
            domain = url.split('/')[2] if '://' in url else url.split('/')[0]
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
                if keyword in url_lower:
                    suspicious_count += url_lower.count(keyword)
            
            return [url_length, num_dots, has_at_symbol, has_https, num_subdomains, count_special_chars, suspicious_count]
            
        except Exception as e:
            print(f"Error extracting features from {url}: {e}")
            return [0, 0, 0, 0, 0, 0, 0]
    
    def get_feature_names(self):
        return ['url_length', 'num_dots', 'has_at_symbol', 'has_https', 'num_subdomains', 'count_special_chars', 'suspicious_count']

# Simple Image Analyzer
class ImageAnalyzer:
    def __init__(self):
        self.phishing_keywords = [
            'login', 'signin', 'verify', 'update', 'secure', 'bank',
            'account', 'password', 'credential', 'payment', 'transaction',
            'wire', 'transfer', 'invoice', 'bill', 'refund', 'claim',
            'reward', 'prize', 'winner', 'lottery', 'urgent', 'immediate',
            'suspended', 'blocked', 'limited', 'expire', 'click here',
            'confirm', 'validate', 'authenticate', 'unusual activity',
            'security', 'alert', 'warning', 'danger', 'hack', 'phishing'
        ]
    
    def analyze_image(self, image_path):
        """Simulate image analysis"""
        try:
            filename = os.path.basename(image_path).lower()
            
            # Simulate text extraction based on filename
            if any(word in filename for word in ['login', 'signin', 'bank', 'paypal']):
                extracted_text = "login secure account verify password"
                risk_score = 75
            elif any(word in filename for word in ['invoice', 'bill', 'payment']):
                extracted_text = "invoice payment due immediately click here"
                risk_score = 85
            elif any(word in filename for word in ['screenshot', 'capture']):
                extracted_text = "account security alert unusual activity detected"
                risk_score = 65
            else:
                extracted_text = "normal website content safe browsing"
                risk_score = 15
            
            # Determine prediction
            prediction = 'Phishing' if risk_score >= 40 else 'Legitimate'
            confidence = 0.9 if risk_score >= 70 else (0.7 if risk_score >= 40 else 0.8)
            
            # Count detected keywords
            detected_keywords = []
            for keyword in self.phishing_keywords:
                if keyword in extracted_text:
                    detected_keywords.append(keyword)
            
            return {
                'success': True,
                'risk_score': risk_score,
                'prediction': prediction,
                'confidence': confidence,
                'threat_classification': 'High Risk Phishing' if risk_score >= 70 else ('Suspicious' if risk_score >= 40 else 'Low Risk'),
                'extracted_text_length': len(extracted_text),
                'detected_keywords': detected_keywords
            }
            
        except Exception as e:
            return {
                'success': False,
                'error': f'Image analysis failed: {str(e)}',
                'risk_score': 0,
                'prediction': 'Unknown'
            }

# Initialize extractors
url_extractor = URLFeatureExtractor()
image_analyzer = ImageAnalyzer()

# Helper functions
def calculate_risk_score(prediction, confidence):
    if prediction == 'Phishing':
        return int(min(confidence * 100, 100))
    else:
        return int((1 - confidence) * 50)

def validate_url(url):
    if not url:
        return None
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url

# Web Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    # Check if user is logged in
    if 'user_id' not in session:
        return render_template('login.html')
    return render_template('dashboard.html')

@app.route('/history')
def history():
    # Check if user is logged in
    if 'user_id' not in session:
        return render_template('login.html')
    return render_template('history.html')

@app.route('/settings')
def settings():
    # Check if user is logged in
    if 'user_id' not in session:
        return render_template('login.html')
    return render_template('settings.html')

# API Routes
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        
        if not data or not data.get('username') or not data.get('email') or not data.get('password'):
            return jsonify({'error': 'Username, email, and password are required'}), 400
        
        username = data['username'].strip()
        email = data['email'].strip().lower()
        password = data['password']
        
        if len(username) < 3:
            return jsonify({'error': 'Username must be at least 3 characters'}), 400
        
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters'}), 400
        
        if username in users:
            return jsonify({'error': 'Username already exists'}), 409
        
        if any(user['email'] == email for user in users.values()):
            return jsonify({'error': 'Email already registered'}), 409
        
        # Create user
        user_id = len(users) + 1
        users[username] = {
            'id': user_id,
            'username': username,
            'email': email,
            'password_hash': generate_password_hash(password),
            'created_at': datetime.utcnow().isoformat()
        }
        
        return jsonify({
            'message': 'User registered successfully',
            'user': {
                'id': user_id,
                'username': username,
                'email': email,
                'created_at': users[username]['created_at']
            }
        }), 201
        
    except Exception as e:
        return jsonify({'error': 'Registration failed', 'details': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        
        if not data or not data.get('username') or not data.get('password'):
            return jsonify({'error': 'Username and password are required'}), 400
        
        username = data['username'].strip()
        password = data['password']
        
        # Find user
        user = None
        if username in users:
            user_data = users[username]
            if check_password_hash(user_data['password_hash'], password):
                user = user_data
        else:
            # Check by email
            for user_data in users.values():
                if user_data['email'] == username.lower() and check_password_hash(user_data['password_hash'], password):
                    user = user_data
                    break
        
        if not user:
            return jsonify({'error': 'Invalid username or password'}), 401
        
        # Set session
        session['user_id'] = user['id']
        session['username'] = user['username']
        
        return jsonify({
            'message': 'Login successful',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email']
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Login failed', 'details': str(e)}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    try:
        session.clear()
        return jsonify({'message': 'Logout successful'}), 200
    except Exception as e:
        return jsonify({'error': 'Logout failed', 'details': str(e)}), 500

@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        data = request.get_json()
        url = data.get('url')
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        # Validate and normalize URL
        url = validate_url(url)
        if not url:
            return jsonify({'error': 'Invalid URL format'}), 400
        
        # Start timing
        start_time = time.time()
        
        # Extract features and analyze
        features = url_extractor.extract_features(url)
        
        # Rule-based prediction
        suspicious_count = features[6]
        has_at_symbol = features[2]
        num_dots = features[1]
        has_https = features[3]
        
        # Calculate risk factors
        risk_factors = 0
        if suspicious_count > 0:
            risk_factors += suspicious_count * 15
        if has_at_symbol:
            risk_factors += 25
        if num_dots > 3:
            risk_factors += 10
        if not has_https:
            risk_factors += 20
        
        # Determine prediction
        if risk_factors >= 30:
            prediction = 'Phishing'
            confidence = min(risk_factors / 100, 0.95)
        else:
            prediction = 'Legitimate'
            confidence = 1 - (risk_factors / 100)
        
        # Calculate risk score
        risk_score = calculate_risk_score(prediction, confidence)
        
        # Calculate processing time
        processing_time = time.time() - start_time
        
        # Save to history
        scan_id = len(scan_history) + 1
        user_id = session['user_id']
        if user_id not in scan_history:
            scan_history[user_id] = []
        
        scan_record = {
            'id': scan_id,
            'input_type': 'URL',
            'input_value': url,
            'prediction': prediction,
            'confidence_score': confidence,
            'risk_score': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        scan_history[user_id].append(scan_record)
        
        return jsonify({
            'url': url,
            'prediction': prediction,
            'confidence_score': round(confidence * 100, 2),
            'risk_score': risk_score,
            'processing_time': round(processing_time, 3),
            'features': features,
            'feature_names': url_extractor.get_feature_names(),
            'scan_id': scan_id
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'URL analysis failed', 'details': str(e)}), 500

@app.route('/api/analyze-image', methods=['POST'])
def analyze_image():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        if 'image' not in request.files:
            return jsonify({'error': 'Image file is required'}), 400
        
        file = request.files['image']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        # Validate file type
        allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'bmp'}
        if not file.filename.lower().split('.')[-1] in allowed_extensions:
            return jsonify({'error': 'Invalid file type. Allowed: png, jpg, jpeg, gif, bmp'}), 400
        
        # Simulate analysis
        analysis_result = image_analyzer.analyze_image(file.filename)
        
        if not analysis_result['success']:
            return jsonify({'error': 'Image analysis failed', 'details': analysis_result.get('error', 'Unknown error')}), 500
        
        # Save to history
        scan_id = len(scan_history) + 1
        user_id = session['user_id']
        if user_id not in scan_history:
            scan_history[user_id] = []
        
        scan_record = {
            'id': scan_id,
            'input_type': 'Image',
            'input_value': file.filename,
            'prediction': analysis_result['prediction'],
            'confidence_score': analysis_result['confidence'],
            'risk_score': analysis_result['risk_score'],
            'timestamp': datetime.utcnow().isoformat()
        }
        scan_history[user_id].append(scan_record)
        
        return jsonify({
            'filename': file.filename,
            'prediction': analysis_result['prediction'],
            'confidence_score': round(analysis_result['confidence'] * 100, 2),
            'risk_score': analysis_result['risk_score'],
            'threat_category': analysis_result.get('threat_classification'),
            'processing_time': 0.5,
            'extracted_text_length': analysis_result.get('extracted_text_length', 0),
            'detected_keywords': analysis_result.get('detected_keywords', []),
            'scan_id': scan_id
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Image analysis failed', 'details': str(e)}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        user_id = session['user_id']
        user_scans = scan_history.get(user_id, [])
        
        # Sort by most recent
        user_scans_sorted = sorted(user_scans, key=lambda x: x['timestamp'], reverse=True)
        
        # Get statistics
        total_scans = len(user_scans)
        phishing_count = len([scan for scan in user_scans if scan['prediction'] == 'Phishing'])
        safe_count = total_scans - phishing_count
        
        return jsonify({
            'history': user_scans_sorted,
            'statistics': {
                'total_scans': total_scans,
                'phishing_detected': phishing_count,
                'safe_urls': safe_count
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch history', 'details': str(e)}), 500

@app.route('/api/dashboard-stats', methods=['GET'])
def get_dashboard_stats():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        user_id = session['user_id']
        user_scans = scan_history.get(user_id, [])
        
        total_scans = len(user_scans)
        phishing_count = len([scan for scan in user_scans if scan['prediction'] == 'Phishing'])
        safe_count = total_scans - phishing_count
        
        recent_scans = sorted(user_scans, key=lambda x: x['timestamp'], reverse=True)[:10]
        
        return jsonify({
            'statistics': {
                'total_scans': total_scans,
                'phishing_detected': phishing_count,
                'safe_urls': safe_count
            },
            'recent_scans': recent_scans
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch dashboard stats', 'details': str(e)}), 500

@app.route('/api/settings', methods=['GET'])
def get_settings():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        username = session['username']
        user = users.get(username, {})
        
        return jsonify({
            'user': user,
            'settings': {
                'email_alerts_enabled': True,
                'weekly_report_enabled': True,
                'scan_sensitivity': 'medium',
                'theme': 'dark'
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch settings', 'details': str(e)}), 500

@app.route('/api/update-profile', methods=['PUT'])
def update_profile():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        data = request.get_json()
        username = session['username']
        user = users.get(username)
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Update allowed fields
        if 'username' in data:
            new_username = data['username'].strip()
            if len(new_username) < 3:
                return jsonify({'error': 'Username must be at least 3 characters long'}), 400
            
            if new_username != username and new_username in users:
                return jsonify({'error': 'Username already exists'}), 409
            
            # Update username in users dict
            users[new_username] = users.pop(username)
            users[new_username]['username'] = new_username
            session['username'] = new_username
            user = users[new_username]
        
        if 'email' in data:
            email = data['email'].strip().lower()
            
            # Check if email is taken by another user
            for uname, udata in users.items():
                if udata['email'] == email and uname != session['username']:
                    return jsonify({'error': 'Email already registered'}), 409
            
            user['email'] = email
        
        # Update password if provided
        if 'current_password' in data and 'new_password' in data:
            if not check_password_hash(user['password_hash'], data['current_password']):
                return jsonify({'error': 'Current password is incorrect'}), 400
            
            if len(data['new_password']) < 6:
                return jsonify({'error': 'New password must be at least 6 characters long'}), 400
            
            user['password_hash'] = generate_password_hash(data['new_password'])
        
        return jsonify({
            'message': 'Profile updated successfully',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email']
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Profile update failed', 'details': str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'healthy',
        'model_loaded': False,
        'model_type': 'Rule-based (Standalone Mode)',
        'timestamp': datetime.utcnow().isoformat()
    })

if __name__ == '__main__':
    print("🚀 Starting AegisAI Standalone Backend Server...")
    print("📊 Database: In-memory (demo mode)")
    print("🧠 ML Model: Rule-based (standalone)")
    print("🌐 Server: http://localhost:5000")
    print("⚠️  Data will be lost when server restarts (demo mode)")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
