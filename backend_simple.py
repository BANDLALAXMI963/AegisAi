"""
Simplified AegisAI Backend - Works without scikit-learn
For quick testing without complex ML dependencies
"""

from flask import Flask, request, jsonify, session, render_template
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
from werkzeug.utils import secure_filename
import time

# Initialize Flask App
app = Flask(__name__)
app.secret_key = 'aegisai-secret-key-change-in-production'

# Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///aegisai.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'

# Initialize Extensions
db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Database Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    profile_image = db.Column(db.String(100), default='default_profile.jpg')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scans = db.relationship('ScanHistory', backref='user', lazy=True, cascade='all, delete-orphan')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'profile_image': self.profile_image,
            'created_at': self.created_at.isoformat()
        }

class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    input_type = db.Column(db.String(10))  # URL / Image
    input_value = db.Column(db.Text)
    prediction = db.Column(db.String(20))
    confidence_score = db.Column(db.Float)
    risk_score = db.Column(db.Integer)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'input_type': self.input_type,
            'input_value': self.input_value,
            'prediction': self.prediction,
            'confidence_score': round(self.confidence_score * 100, 2),
            'risk_score': self.risk_score,
            'timestamp': self.timestamp.isoformat()
        }

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Create database tables
with app.app_context():
    db.create_all()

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
@login_required
def dashboard():
    return render_template('dashboard.html')

@app.route('/history')
@login_required
def history():
    return render_template('history.html')

@app.route('/settings')
@login_required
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
        
        if User.query.filter_by(username=username).first():
            return jsonify({'error': 'Username already exists'}), 409
        
        if User.query.filter_by(email=email).first():
            return jsonify({'error': 'Email already registered'}), 409
        
        user = User(username=username, email=email)
        user.set_password(password)
        
        db.session.add(user)
        db.session.commit()
        
        return jsonify({
            'message': 'User registered successfully',
            'user': user.to_dict()
        }), 201
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Registration failed', 'details': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        
        if not data or not data.get('username') or not data.get('password'):
            return jsonify({'error': 'Username and password are required'}), 400
        
        username = data['username'].strip()
        password = data['password']
        
        user = User.query.filter(
            (User.username == username) | (User.email == username.lower())
        ).first()
        
        if not user or not user.check_password(password):
            return jsonify({'error': 'Invalid username or password'}), 401
        
        login_user(user)
        
        return jsonify({
            'message': 'Login successful',
            'user': user.to_dict()
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Login failed', 'details': str(e)}), 500

@app.route('/api/logout', methods=['POST'])
@login_required
def logout():
    try:
        logout_user()
        return jsonify({'message': 'Logout successful'}), 200
    except Exception as e:
        return jsonify({'error': 'Logout failed', 'details': str(e)}), 500

@app.route('/api/analyze-url', methods=['POST'])
@login_required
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
        
        # Save to database
        scan_record = ScanHistory(
            user_id=current_user.id,
            input_type='URL',
            input_value=url,
            prediction=result['prediction'],
            confidence_score=result['confidence'],
            risk_score=result['risk_score']
        )
        
        db.session.add(scan_record)
        db.session.commit()
        
        return jsonify({
            'url': url,
            'prediction': result['prediction'],
            'confidence': round(float(result['confidence']), 2),
            'risk_score': result['risk_score'],
            'processing_time': round(processing_time, 3),
            'reasons': result['reasons'],
            'scan_id': scan_record.id
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'URL analysis failed', 'details': str(e)}), 500

@app.route('/api/analyze-image', methods=['POST'])
@login_required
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
        
        # Save file
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{timestamp}_{filename}"
        
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        # Simple image analysis (simulate)
        import random
        risk_score = random.randint(10, 80)
        prediction = 'Phishing' if risk_score > 40 else 'Legitimate'
        confidence = 0.8 if prediction == 'Phishing' else 0.9
        
        # Save to database
        scan_record = ScanHistory(
            user_id=current_user.id,
            input_type='Image',
            input_value=filename,
            prediction=prediction,
            confidence_score=confidence,
            risk_score=risk_score
        )
        
        db.session.add(scan_record)
        db.session.commit()
        
        return jsonify({
            'filename': filename,
            'prediction': prediction,
            'confidence': round(float(confidence), 2),
            'risk_score': risk_score,
            'message': 'Image analysis completed (OCR not available in simple mode)'
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Image analysis failed', 'details': str(e)}), 500

@app.route('/api/history', methods=['GET'])
@login_required
def get_history():
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 20, type=int)
        
        query = ScanHistory.query.filter_by(user_id=current_user.id)
        query = query.order_by(ScanHistory.timestamp.desc())
        
        pagination = query.paginate(page=page, per_page=per_page, error_out=False)
        
        total_scans = ScanHistory.query.filter_by(user_id=current_user.id).count()
        phishing_count = ScanHistory.query.filter_by(user_id=current_user.id, prediction='Phishing').count()
        safe_count = total_scans - phishing_count
        
        return jsonify({
            'history': [scan.to_dict() for scan in pagination.items],
            'pagination': {
                'page': page,
                'per_page': per_page,
                'total': pagination.total,
                'pages': pagination.pages,
                'has_next': pagination.has_next,
                'has_prev': pagination.has_prev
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
@login_required
def get_dashboard_stats():
    try:
        total_scans = ScanHistory.query.filter_by(user_id=current_user.id).count()
        phishing_count = ScanHistory.query.filter_by(user_id=current_user.id, prediction='Phishing').count()
        safe_count = total_scans - phishing_count
        
        recent_scans = ScanHistory.query.filter_by(user_id=current_user.id)\
            .order_by(ScanHistory.timestamp.desc())\
            .limit(10).all()
        
        return jsonify({
            'statistics': {
                'total_scans': total_scans,
                'phishing_detected': phishing_count,
                'safe_urls': safe_count
            },
            'recent_scans': [scan.to_dict() for scan in recent_scans]
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch dashboard stats', 'details': str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'healthy',
        'model_loaded': False,
        'mode': 'simple (rule-based)',
        'timestamp': datetime.utcnow().isoformat()
    })

if __name__ == '__main__':
    print("🚀 Starting AegisAI Simple Backend Server...")
    print("📊 Database: SQLite (aegisai.db)")
    print("🧠 ML Model: Rule-based (simple mode)")
    print("🌐 Server: http://localhost:5000")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
