"""
Complete Flask Backend for AegisAI Phishing Detection System
Integrates ML model, database, user authentication, and API endpoints
"""

from flask import Flask, request, jsonify, session, render_template
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import pickle
import numpy as np
import os
from utils.feature_extractor import URLFeatureExtractor
from utils.image_analyzer import ImageAnalyzer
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

# Load ML Model
try:
    with open('aegis_model.pkl', 'rb') as f:
        model_data = pickle.load(f)
    rf_model = model_data['model']
    scaler = model_data['scaler']
    feature_names = model_data['feature_names']
    extractor = URLFeatureExtractor()
    image_analyzer = ImageAnalyzer()
    print("✅ ML Model loaded successfully")
except FileNotFoundError:
    print("⚠️ Model file not found. Please run train_model.py first")
    rf_model = None
    scaler = None
    feature_names = None
    extractor = URLFeatureExtractor()
    image_analyzer = ImageAnalyzer()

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

# Helper Functions
def calculate_risk_score(prediction, confidence):
    """Calculate risk score based on prediction and confidence"""
    if prediction == 'Phishing':
        return int(min(confidence * 100, 100))
    else:
        return int((1 - confidence) * 50)

def validate_url(url):
    """Basic URL validation"""
    if not url:
        return False
    
    # Add https if missing
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    return url

# Web Routes (Serve HTML Pages)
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
    """User registration endpoint"""
    try:
        data = request.get_json()
        
        if not data or not data.get('username') or not data.get('email') or not data.get('password'):
            return jsonify({'error': 'Username, email, and password are required'}), 400
        
        username = data['username'].strip()
        email = data['email'].strip().lower()
        password = data['password']
        
        # Validation
        if len(username) < 3:
            return jsonify({'error': 'Username must be at least 3 characters'}), 400
        
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters'}), 400
        
        # Check if user exists
        if User.query.filter_by(username=username).first():
            return jsonify({'error': 'Username already exists'}), 409
        
        if User.query.filter_by(email=email).first():
            return jsonify({'error': 'Email already registered'}), 409
        
        # Create user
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
    """User login endpoint"""
    try:
        data = request.get_json()
        
        if not data or not data.get('username') or not data.get('password'):
            return jsonify({'error': 'Username and password are required'}), 400
        
        username = data['username'].strip()
        password = data['password']
        
        # Find user
        user = User.query.filter(
            (User.username == username) | (User.email == username.lower())
        ).first()
        
        if not user or not user.check_password(password):
            return jsonify({'error': 'Invalid username or password'}), 401
        
        # Login user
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
    """User logout endpoint"""
    try:
        logout_user()
        return jsonify({'message': 'Logout successful'}), 200
    except Exception as e:
        return jsonify({'error': 'Logout failed', 'details': str(e)}), 500

@app.route('/api/analyze-url', methods=['POST'])
@login_required
def analyze_url():
    """URL analysis endpoint"""
    try:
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
        
        # Extract features
        try:
            features = extractor.extract_features(url)
        except Exception as e:
            return jsonify({'error': 'Feature extraction failed', 'details': str(e)}), 500
        
        # Make prediction
        if rf_model is not None and scaler is not None:
            try:
                features_scaled = scaler.transform(np.array(features).reshape(1, -1))
                prediction_proba = rf_model.predict_proba(features_scaled)[0]
                prediction = 'Phishing' if prediction_proba[1] > 0.5 else 'Legitimate'
                confidence = max(prediction_proba)
            except Exception as e:
                return jsonify({'error': 'Model prediction failed', 'details': str(e)}), 500
        else:
            # Fallback to rule-based prediction
            suspicious_count = features[6]  # suspicious keywords count
            prediction = 'Phishing' if suspicious_count > 0 else 'Legitimate'
            confidence = 0.8 if suspicious_count > 0 else 0.9
        
        # Calculate risk score
        risk_score = calculate_risk_score(prediction, confidence)
        
        # Calculate processing time
        processing_time = time.time() - start_time
        
        # Save to database
        scan_record = ScanHistory(
            user_id=current_user.id,
            input_type='URL',
            input_value=url,
            prediction=prediction,
            confidence_score=confidence,
            risk_score=risk_score
        )
        
        db.session.add(scan_record)
        db.session.commit()
        
        return jsonify({
            'url': url,
            'prediction': prediction,
            'confidence': round(float(confidence), 2),
            'risk_score': risk_score,
            'processing_time': round(processing_time, 3),
            'features': features.tolist(),
            'feature_names': feature_names,
            'scan_id': scan_record.id
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'URL analysis failed', 'details': str(e)}), 500

@app.route('/api/analyze-image', methods=['POST'])
@login_required
def analyze_image():
    """Image analysis endpoint using OCR"""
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
        
        # Start timing
        start_time = time.time()
        
        # Analyze image
        try:
            analysis_result = image_analyzer.analyze_image(file_path)
            
            if not analysis_result['success']:
                return jsonify({
                    'error': 'Image analysis failed',
                    'details': analysis_result.get('error', 'Unknown error')
                }), 500
            
            # Determine prediction
            risk_score = analysis_result['risk_score']
            prediction = 'Phishing' if risk_score >= 40 else 'Legitimate'
            confidence = 0.9 if risk_score >= 70 else (0.7 if risk_score >= 40 else 0.8)
            
            # Calculate processing time
            processing_time = time.time() - start_time
            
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
                'processing_time': round(processing_time, 3),
                'extracted_text_length': analysis_result.get('extracted_text_length', 0),
                'detected_keywords': analysis_result.get('detected_keywords', []),
                'threat_classification': analysis_result.get('threat_classification'),
                'scan_id': scan_record.id
            }), 200
            
        except Exception as e:
            return jsonify({'error': 'OCR analysis failed', 'details': str(e)}), 500
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Image analysis failed', 'details': str(e)}), 500

@app.route('/api/history', methods=['GET'])
@login_required
def get_history():
    """Get user scan history"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 20, type=int)
        input_type = request.args.get('input_type', '')
        prediction = request.args.get('prediction', '')
        
        # Build query
        query = ScanHistory.query.filter_by(user_id=current_user.id)
        
        if input_type:
            query = query.filter(ScanHistory.input_type == input_type)
        
        if prediction:
            query = query.filter(ScanHistory.prediction == prediction)
        
        # Order by most recent
        query = query.order_by(ScanHistory.timestamp.desc())
        
        # Paginate
        pagination = query.paginate(page=page, per_page=per_page, error_out=False)
        
        # Get statistics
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
    """Get dashboard statistics"""
    try:
        # Basic statistics
        total_scans = ScanHistory.query.filter_by(user_id=current_user.id).count()
        phishing_count = ScanHistory.query.filter_by(user_id=current_user.id, prediction='Phishing').count()
        safe_count = total_scans - phishing_count
        
        # Recent scans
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

@app.route('/api/update-profile', methods=['PUT'])
@login_required
def update_profile():
    """Update user profile"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        user = current_user
        
        # Update username
        if 'username' in data:
            username = data['username'].strip()
            if len(username) < 3:
                return jsonify({'error': 'Username must be at least 3 characters'}), 400
            
            existing_user = User.query.filter_by(username=username).first()
            if existing_user and existing_user.id != user.id:
                return jsonify({'error': 'Username already exists'}), 409
            
            user.username = username
        
        # Update email
        if 'email' in data:
            email = data['email'].strip().lower()
            
            existing_user = User.query.filter_by(email=email).first()
            if existing_user and existing_user.id != user.id:
                return jsonify({'error': 'Email already registered'}), 409
            
            user.email = email
        
        # Update password
        if 'current_password' in data and 'new_password' in data:
            if not user.check_password(data['current_password']):
                return jsonify({'error': 'Current password is incorrect'}), 400
            
            if len(data['new_password']) < 6:
                return jsonify({'error': 'New password must be at least 6 characters'}), 400
            
            user.set_password(data['new_password'])
        
        db.session.commit()
        
        return jsonify({
            'message': 'Profile updated successfully',
            'user': user.to_dict()
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Profile update failed', 'details': str(e)}), 500

# Error Handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Page not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return jsonify({'error': 'Internal server error'}), 500

@app.errorhandler(401)
def unauthorized(error):
    return jsonify({'error': 'Unauthorized access'}), 401

# Health Check
@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'model_loaded': rf_model is not None,
        'timestamp': datetime.utcnow().isoformat()
    })

if __name__ == '__main__':
    print("🚀 Starting AegisAI Backend Server...")
    print("📊 Database: SQLite (aegisai.db)")
    print("🧠 ML Model:", "Loaded" if rf_model else "Not Found")
    print("🔍 OCR Engine:", "Ready" if image_analyzer else "Not Ready")
    print("🌐 Server: http://localhost:5000")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
