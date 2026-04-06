from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

db = SQLAlchemy()

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    profile_image = db.Column(db.String(300), default='default.png')

    def set_password(self, password):
        self.password = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password, password)

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "profile_image": self.profile_image
        }

class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    input_type = db.Column(db.String(50))
    input_value = db.Column(db.String(300))
    prediction = db.Column(db.String(50))
    confidence_score = db.Column(db.Float)
    risk_score = db.Column(db.Integer)
    threat_category = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "input_type": self.input_type,
            "input_value": self.input_value,
            "prediction": self.prediction,
            "confidence_score": self.confidence_score,
            "risk_score": self.risk_score,
            "threat_category": self.threat_category,
            "timestamp": self.timestamp.isoformat()
        }
