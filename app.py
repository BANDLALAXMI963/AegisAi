from flask_login import login_required, current_user
from flask import Flask, render_template
from flask_login import LoginManager, login_required
from models import db, User
from routes import main_bp
import os

def create_app():
    app = Flask(__name__)

    # ---- CONFIG ----
    app.config['SECRET_KEY'] = 'aegisai-secret-key'
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///aegisai.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['UPLOAD_FOLDER'] = 'uploads'

    # ---- INIT DB ----
    db.init_app(app)

    # ---- LOGIN MANAGER ----
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'login_page'

    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    # ---- REGISTER BLUEPRINT ----
    app.register_blueprint(main_bp)

    # ---- CREATE DB ----
    with app.app_context():
        db.create_all()

    # ---- WEB PAGES ----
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
    def history_page():
        return render_template('history.html')

    @app.route('/settings')
    @login_required
    def settings_page():
        return render_template('settings.html')

    @app.route('/forgot-password')
    def forgot_password_page():
        return render_template('forgot_password.html')

    return app

if __name__ == '__main__':
    app = create_app()
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    print("🚀 Starting AegisAI Backend Server...")
    print("📊 Database: SQLite (aegisai.db)")
    print("🌐 Server: http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
