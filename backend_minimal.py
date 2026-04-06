"""
Minimal AegisAI Backend - No external dependencies except Flask
Works with just basic Flask installation
"""

from flask import Flask, request, jsonify, session, render_template
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
import time
import json

# Initialize Flask App
app = Flask(__name__)
app.secret_key = 'aegisai-secret-key-change-in-production'

# Simple in-memory database (for demo)
users = {}
scan_history = []

# Simple URL Analysis (Rule-based)
def analyze_url_simple(url):
    """Simple rule-based URL analysis"""
    risk_score = 0
    reasons = []
    
    # Check for suspicious indicators
    if 'http://' in url and not 'https://' in url:
        risk_score += 20
        reasons.append('HTTP instead of HTTPS')
    
    if '@' in url:
        risk_score += 30
        reasons.append('Contains @ symbol')
    
    # Count dots
    dot_count = url.count('.')
    if dot_count > 3:
        risk_score += 15
        reasons.append('Too many dots')
    
    # Check for suspicious words
    suspicious_words = ['login', 'secure', 'verify', 'account', 'update', 'bank', 'paypal', 'signin']
    found_suspicious = [word for word in suspicious_words if word in url.lower()]
    if found_suspicious:
        risk_score += len(found_suspicious) * 10
        reasons.append(f'Suspicious words: {", ".join(found_suspicious)}')
    
    # Check for IP address
    import re
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    if re.search(ip_pattern, url):
        risk_score += 40
        reasons.append('Contains IP address')
    
    # Determine prediction
    if risk_score >= 50:
        prediction = 'Phishing'
        confidence = min(risk_score / 100, 0.95)
    else:
        prediction = 'Legitimate'
        confidence = 1 - (risk_score / 100)
    
    return {
        'prediction': prediction,
        'confidence': confidence,
        'risk_score': risk_score,
        'reasons': reasons
    }

# Web Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/history')
def history():
    return render_template('history.html')

@app.route('/settings')
def settings():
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
        data = request.get_json()
        url = data.get('url')
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        # Validate URL format
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        # Start timing
        start_time = time.time()
        
        # Analyze URL
        result = analyze_url_simple(url)
        
        # Calculate processing time
        processing_time = time.time() - start_time
        
        # Save to history
        scan_record = {
            'id': len(scan_history) + 1,
            'user_id': session.get('user_id', 0),
            'input_type': 'URL',
            'input_value': url,
            'prediction': result['prediction'],
            'confidence_score': result['confidence'],
            'risk_score': result['risk_score'],
            'timestamp': datetime.utcnow().isoformat()
        }
        scan_history.append(scan_record)
        
        return jsonify({
            'url': url,
            'prediction': result['prediction'],
            'confidence': round(float(result['confidence']), 2),
            'risk_score': result['risk_score'],
            'processing_time': round(processing_time, 3),
            'reasons': result['reasons'],
            'scan_id': scan_record['id']
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'URL analysis failed', 'details': str(e)}), 500

@app.route('/api/analyze-image', methods=['POST'])
def analyze_image():
    try:
        if 'image' not in request.files:
            return jsonify({'error': 'Image file is required'}), 400
        
        file = request.files['image']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        # Validate file type
        allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'bmp'}
        if not file.filename.lower().split('.')[-1] in allowed_extensions:
            return jsonify({'error': 'Invalid file type. Allowed: png, jpg, jpeg, gif, bmp'}), 400
        
        # Simple image analysis (simulate)
        import random
        risk_score = random.randint(10, 80)
        prediction = 'Phishing' if risk_score > 40 else 'Legitimate'
        confidence = 0.8 if prediction == 'Phishing' else 0.9
        
        # Save to history
        scan_record = {
            'id': len(scan_history) + 1,
            'user_id': session.get('user_id', 0),
            'input_type': 'Image',
            'input_value': file.filename,
            'prediction': prediction,
            'confidence_score': confidence,
            'risk_score': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        scan_history.append(scan_record)
        
        return jsonify({
            'filename': file.filename,
            'prediction': prediction,
            'confidence': round(float(confidence), 2),
            'risk_score': risk_score,
            'message': 'Image analysis completed (simulated)'
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Image analysis failed', 'details': str(e)}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 20))
        
        # Filter by current user
        user_scans = [scan for scan in scan_history if scan['user_id'] == session.get('user_id', 0)]
        user_scans.reverse()  # Most recent first
        
        # Pagination
        start = (page - 1) * per_page
        end = start + per_page
        paginated_scans = user_scans[start:end]
        
        total_scans = len(user_scans)
        phishing_count = len([scan for scan in user_scans if scan['prediction'] == 'Phishing'])
        safe_count = total_scans - phishing_count
        
        return jsonify({
            'history': paginated_scans,
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': total_scans,
                'pages': (total_scans + per_page - 1) // per_page,
                'has_next': end < total_scans,
                'has_prev': page > 1
            },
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
        # Filter by current user
        user_scans = [scan for scan in scan_history if scan['user_id'] == session.get('user_id', 0)]
        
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

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'healthy',
        'model_loaded': False,
        'mode': 'minimal (in-memory)',
        'timestamp': datetime.utcnow().isoformat()
    })

if __name__ == '__main__':
    print("🚀 Starting AegisAI Minimal Backend Server...")
    print("📊 Database: In-memory (demo mode)")
    print("🧠 ML Model: Rule-based (minimal)")
    print("🌐 Server: http://localhost:5000")
    print("⚠️  Data will be lost when server restarts (demo mode)")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
