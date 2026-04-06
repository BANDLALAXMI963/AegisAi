from flask import Blueprint, request, jsonify, current_app
from flask_login import login_user, logout_user, login_required, current_user
from models import db, User, ScanHistory
from datetime import datetime
import os
from werkzeug.utils import secure_filename
import time

main_bp = Blueprint('main', __name__)

# ---- USER AUTH ROUTES ----

@main_bp.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or not all(k in data for k in ['username', 'email', 'password']):
        return jsonify({'error': 'username, email, and password required'}), 400

    if User.query.filter_by(username=data['username']).first():
        return jsonify({'error': 'Username exists'}), 409
    if User.query.filter_by(email=data['email'].lower()).first():
        return jsonify({'error': 'Email exists'}), 409

    user = User(
        username=data['username'],
        email=data['email'].lower()
    )
    user.set_password(data['password'])

    db.session.add(user)
    db.session.commit()
    return jsonify({'message': 'User registered', 'user': user.to_dict()}), 201

@main_bp.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not all(k in data for k in ['username', 'password']):
        return jsonify({'error': 'username and password required'}), 400

    user = User.query.filter(
        (User.username == data['username']) | (User.email == data['username'].lower())
    ).first()

    if not user or not user.check_password(data['password']):
        return jsonify({'error': 'Invalid credentials'}), 401

    login_user(user)
    return jsonify({'message': 'Login success', 'user': user.to_dict()}), 200

@main_bp.route('/api/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    return jsonify({'message': 'Logout success'}), 200

# ---- FORGOT PASSWORD ----
@main_bp.route('/api/forgot-password', methods=['GET'])
def forgot_password():
    return jsonify({'message': 'Forgot password page placeholder'}), 200

# ---- HISTORY ----
@main_bp.route('/api/history', methods=['GET'])
@login_required
def history():
    scans = ScanHistory.query.filter_by(user_id=current_user.id).order_by(ScanHistory.timestamp.desc()).all()
    return jsonify([s.to_dict() for s in scans]), 200

# ---- SETTINGS ----
@main_bp.route('/api/settings', methods=['GET'])
@login_required
def settings():
    return jsonify({
        'user': current_user.to_dict(),
        'settings': {
            'email_alerts_enabled': True,
            'weekly_report_enabled': True,
            'scan_sensitivity': 'medium',
            'theme': 'dark'
        }
    }), 200
