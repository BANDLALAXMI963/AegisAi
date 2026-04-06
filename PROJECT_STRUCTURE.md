# AegisAI Project Structure

```
AegisAI/
│
├── static/                    # Static files (CSS, JS, images)
│
├── templates/                 # HTML templates
│   ├── index.html            # Landing page
│   ├── login.html            # Login page
│   ├── dashboard.html        # Main dashboard
│   ├── history.html          # Scan history page
│   └── settings.html         # Settings page
│
├── utils/                     # Utility modules
│   ├── __init__.py
│   ├── feature_extractor.py  # URL feature extraction (7 features)
│   └── image_analyzer.py     # OCR-based image analysis
│
├── models.py                  # Database models (User, ScanHistory)
├── routes.py                  # API routes and endpoints
├── app.py                     # Main Flask application
├── config.py                  # Configuration settings
├── train_model.py             # ML model training script
├── requirements.txt           # Python dependencies
├── dataset_sample.csv         # Sample training data
├── aegis_model.pkl           # Trained ML model (generated)
└── database.db               # SQLite database (generated)
```

## Database Schema

### Users Table
- `id` (Primary Key)
- `username` (Unique)
- `email` (Unique)
- `password_hash`
- `profile_image`
- `created_at`

### ScanHistory Table
- `id` (Primary Key)
- `user_id` (Foreign Key → Users.id)
- `input_type` (URL/Image)
- `input_value` (Text)
- `prediction` (Legitimate/Phishing)
- `confidence_score` (Float)
- `risk_score` (Integer)
- `threat_category` (Optional)
- `timestamp`

## Feature Extraction (7 Features)

1. **URL length** - Total length of the URL
2. **Number of dots** - Count of '.' characters
3. **Presence of @** - Binary (1 if @ present, 0 otherwise)
4. **Presence of https** - Binary (1 if https, 0 otherwise)
5. **Number of subdomains** - Count of subdomain levels
6. **Count of special characters** - Special chars count
7. **Suspicious keywords** - Count of phishing-related words

## Image OCR Analysis

- Extracts text from screenshots using pytesseract
- Analyzes text for phishing keywords
- Calculates risk score (0-100)
- Provides threat classification
- Returns detailed analysis report

## API Endpoints

- `POST /register` - User registration
- `POST /login` - User authentication
- `POST /logout` - Session termination
- `POST /analyze-url` - URL phishing detection
- `POST /analyze-image` - Image OCR analysis
- `GET /history` - Scan history with pagination
- `PUT /update-profile` - Profile management

## Key Technologies

- **Backend**: Flask, SQLAlchemy, Flask-Login
- **ML**: scikit-learn (Random Forest)
- **OCR**: pytesseract, Pillow
- **Database**: SQLite
- **Security**: bcrypt password hashing
- **Frontend**: HTML5, CSS3, JavaScript

## Installation & Setup

1. Install dependencies: `pip install -r requirements.txt`
2. Install Tesseract OCR for image analysis
3. Train model: `python train_model.py`
4. Run app: `python app.py`
5. Access at: `http://localhost:5000`

## Security Features

- bcrypt password hashing
- Session management
- Input validation
- File upload security
- SQL injection prevention
- XSS protection
