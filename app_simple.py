"""
Simple Working AegisAI Flask Application
No external dependencies, self-contained HTML
"""

from flask import Flask, request, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import time

app = Flask(__name__)
app.secret_key = 'aegisai-secret-key'

# In-memory database
users = {}
scans = {}

# Simple HTML templates
INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAI</title>
    <link href="https://fonts.googleapis.com/css2?family=Belleza&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Belleza', sans-serif;
            background-color: #000000;
            color: #ffffff;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 20px;
            overflow-x: hidden;
        }

        .container {
            max-width: 800px;
            width: 100%;
            text-align: center;
            animation: fadeInUp 1s ease-out;
        }

        .logo {
            width: 80px;
            height: 80px;
            margin: 0 auto 30px;
            background: linear-gradient(135deg, #ffffff 0%, #808080 100%);
            clip-path: polygon(50% 0%, 0% 100%, 100% 100%);
            animation: pulse 2s infinite;
            box-shadow: 0 10px 30px rgba(255, 255, 255, 0.1);
        }

        h1 {
            font-size: 2.5rem;
            font-weight: 400;
            margin-bottom: 20px;
            line-height: 1.2;
            text-shadow: 0 2px 10px rgba(255, 255, 255, 0.1);
        }

        .description {
            font-size: 1.1rem;
            color: #b0b0b0;
            margin-bottom: 40px;
            line-height: 1.6;
            max-width: 600px;
            margin-left: auto;
            margin-right: auto;
        }

        .url-input-container {
            margin-bottom: 30px;
            position: relative;
        }

        .url-input {
            width: 100%;
            max-width: 500px;
            padding: 15px 20px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            color: #ffffff;
            outline: none;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(0, 0, 0, 0.3);
        }

        .url-input::placeholder {
            color: #808080;
        }

        .url-input:focus {
            background-color: rgba(255, 255, 255, 0.08);
            border-color: rgba(255, 255, 255, 0.4);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.1);
        }

        .check-btn {
            background-color: #ffffff;
            color: #000000;
            border: none;
            padding:15px 40px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            font-weight: 400;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(255, 255, 255, 0.2);
            margin-bottom: 30px;
        }

        .check-btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.3);
            background-color: #f0f0f0;
        }

        .check-btn:active {
            transform: translateY(0);
        }

        .tagline {
            font-size: 1.3rem;
            color: #ffffff;
            margin-bottom: 30px;
            font-weight: 400;
            letter-spacing: 1px;
            text-shadow: 0 2px 10px rgba(255, 255, 255, 0.2);
        }

        .get-started-btn {
            background-color: transparent;
            color: #ffffff;
            border: 2px solid #ffffff;
            padding:15px 50px;
            font-size: 1.1rem;
            font-family: 'Belleza', sans-serif;
            font-weight: 400;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(255, 255, 255, 0.1);
        }

        .get-started-btn:hover {
            background-color: #ffffff;
            color: #000000;
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.2);
        }

        .get-started-btn:active {
            transform: translateY(0);
        }

        @keyframes fadeInUp {
            from {
                opacity: 0;
                transform: translateY(30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes pulse {
            0%, 100% {
                transform: scale(1);
            }
            50% {
                transform: scale(1.05);
            }
        }

        @media (max-width: 768px) {
            h1 {
                font-size: 2rem;
            }
            
            .description {
                font-size: 1rem;
            }
            
            .url-input {
                max-width: 100%;
            }
            
            .check-btn, .get-started-btn {
                width: 100%;
                max-width: 300px;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo"></div>
        <h1>AegisAI-URL Detection</h1>
        <p class="description">
            AegisAI uses machine learning to detect malicious phishing websites and protect users from cyber threats.
        </p>
        
        <div class="tagline">Zero Scam Fear</div>
        
        <a href="/login" class="get-started-btn">Get Started</a>
    </div>
</body>
</html>
"""

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAI - Login</title>
    <link href="https://fonts.googleapis.com/css2?family=Belleza&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Belleza', sans-serif;
            background-color: #000000;
            color: #ffffff;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 20px;
            overflow-x: hidden;
        }

        .container {
            max-width: 400px;
            width: 100%;
            text-align: center;
            animation: fadeInUp 1s ease-out;
        }

        .logo {
            width: 80px;
            height: 80px;
            margin: 0 auto 30px;
            background: linear-gradient(135deg, #ffffff 0%, #808080 100%);
            clip-path: polygon(50% 0%, 0% 100%, 100% 100%);
            animation: pulse 2s infinite;
            box-shadow: 0 10px 30px rgba(255, 255, 255, 0.1);
        }

        h2 {
            font-size: 2.5rem;
            font-weight: 400;
            margin-bottom: 20px;
            line-height: 1.2;
            text-shadow: 0 2px 10px rgba(255, 255, 255, 0.1);
        }

        input {
            width: 100%;
            padding: 15px 20px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            color: #ffffff;
            outline: none;
            transition: all 0.3s ease;
            margin-bottom: 15px;
        }

        input::placeholder {
            color: #808080;
        }

        input:focus {
            background-color: rgba(255, 255, 255, 0.08);
            border-color: rgba(255, 255, 255, 0.4);
        }

        button {
            background-color: #ffffff;
            color: #000000;
            border: none;
            padding: 15px 20px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            font-weight: 400;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(255, 255, 255, 0.2);
            width: 100%;
            margin-bottom: 20px;
        }

        button:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.3);
            background-color: #f0f0f0;
        }

        .toggle {
            margin: 20px 0;
            color: #b0b0b0;
        }

        .toggle a {
            color: #b0b0b0;
            text-decoration: none;
            transition: all 0.3s ease;
        }

        .toggle a:hover {
            color: #ffffff;
        }

        .success {
            color: #28a745;
            font-weight: 600;
        }

        .error {
            color: #dc3545;
            font-weight: 600;
        }

        @keyframes fadeInUp {
            from {
                opacity: 0;
                transform: translateY(30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes pulse {
            0%, 100% {
                transform: scale(1);
            }
            50% {
                transform: scale(1.05);
            }
        }

        @media (max-width: 768px) {
            h2 {
                font-size: 2rem;
            }
            
            .container {
                max-width: 100%;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo"></div>
        <h2>AegisAI Login</h2>
        <div id="loginForm">
            <input type="text" id="username" placeholder="Username or Email">
            <input type="password" id="password" placeholder="Password">
            <button onclick="login()">Login</button>
            <div class="toggle">
                <a href="#" onclick="toggleForm()">Don't have an account? Register</a>
            </div>
            <div class="toggle">
                <a href="/forgot-password">Forgot Password?</a>
            </div>
        </div>
        <div id="registerForm" style="display:none;">
            <input type="text" id="regUsername" placeholder="Username">
            <input type="email" id="regEmail" placeholder="Email">
            <input type="password" id="regPassword" placeholder="Password">
            <button onclick="register()">Register</button>
            <div class="toggle">
                <a href="#" onclick="toggleForm()">Already have an account? Login</a>
            </div>
        </div>
        <div id="message"></div>
    </div>
    <script>
        function toggleForm() {
            const login = document.getElementById('loginForm');
            const reg = document.getElementById('registerForm');
            login.style.display = login.style.display === 'none' ? 'block' : 'none';
            reg.style.display = reg.style.display === 'none' ? 'block' : 'none';
        }
        
        async function login() {
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            
            const response = await fetch('/api/login', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username, password})
            });
            
            const data = await response.json();
            document.getElementById('message').innerHTML = response.ok ? 
                '<p class="success">✅ ' + data.message + '</p>' : 
                '<p class="error">❌ ' + data.error + '</p>';
            
            if (response.ok) setTimeout(() => window.location = '/dashboard', 1000);
        }
        
        async function register() {
            const username = document.getElementById('regUsername').value;
            const email = document.getElementById('regEmail').value;
            const password = document.getElementById('regPassword').value;
            
            const response = await fetch('/api/register', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username, email, password})
            });
            
            const data = await response.json();
            document.getElementById('message').innerHTML = response.ok ? 
                '<p class="success">✅ ' + data.message + '</p>' : 
                '<p class="error">❌ ' + data.error + '</p>';
        }
    </script>
</body>
</html>
"""

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAI - Dashboard</title>
    <link href="https://fonts.googleapis.com/css2?family=Belleza&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Belleza', sans-serif;
            background-color: #000000;
            color: #ffffff;
            min-height: 100vh;
            padding: 20px;
        }

        .container {
            max-width: 1000px;
            margin: 0 auto;
        }

        .nav {
            background: rgba(255, 255, 255, 0.05);
            padding: 15px;
            margin-bottom: 30px;
            border-radius: 8px;
            display: flex;
            justify-content: center;
            gap: 30px;
        }

        .nav a {
            color: #ffffff;
            text-decoration: none;
            font-size: 1.1rem;
            transition: all 0.3s ease;
            padding: 10px 20px;
            border-radius: 5px;
        }

        .nav a:hover {
            background: rgba(255, 255, 255, 0.1);
            color: #ffffff;
        }

        .card {
            background: rgba(255, 255, 255, 0.05);
            padding: 30px;
            margin: 20px 0;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(255, 255, 255, 0.1);
        }

        h2 {
            font-size: 2rem;
            margin-bottom: 20px;
            font-weight: 400;
            color: #ffffff;
        }

        input {
            width: 100%;
            padding: 15px 20px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            color: #ffffff;
            outline: none;
            transition: all 0.3s ease;
            margin-bottom: 15px;
        }

        input::placeholder {
            color: #808080;
        }

        input:focus {
            background-color: rgba(255, 255, 255, 0.08);
            border-color: rgba(255, 255, 255, 0.4);
        }

        button {
            background-color: #ffffff;
            color: #000000;
            border: none;
            padding: 15px 30px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            font-weight: 400;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(255, 255, 255, 0.2);
        }

        button:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.3);
            background-color: #f0f0f0;
        }

        .result {
            background: rgba(255, 255, 255, 0.08);
            padding: 20px;
            margin: 15px 0;
            border-radius: 8px;
            border-left: 4px solid #ffffff;
        }

        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }

        .stat-box {
            background: rgba(255, 255, 255, 0.05);
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }

        .stat-box h3 {
            font-size: 1.2rem;
            margin-bottom: 10px;
            color: #ffffff;
        }

        .stat-box div {
            font-size: 2rem;
            font-weight: bold;
            color: #ffffff;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="nav">
            <a href="/dashboard">Dashboard</a>
            <a href="/history">History</a>
            <a href="/settings">Settings</a>
            <a href="#" onclick="logout()">Logout</a>
        </div>
        
        <h2>🛡️ AegisAI Dashboard</h2>
        
        <div class="stats">
            <div class="stat-box">
                <h3>📊 Total Scans</h3>
                <div id="totalScans">0</div>
            </div>
            <div class="stat-box">
                <h3>🚨 Phishing Detected</h3>
                <div id="phishingCount">0</div>
            </div>
            <div class="stat-box">
                <h3>✅ Safe URLs</h3>
                <div id="safeCount">0</div>
            </div>
        </div>
        
        <div class="card">
            <h3>🔍 URL Analysis</h3>
            <input type="url" id="urlInput" placeholder="Enter URL to analyze...">
            <button onclick="analyzeURL()">Analyze URL</button>
            <div id="urlResult"></div>
        </div>
        
        <div class="card">
            <h3>📷 Image Analysis</h3>
            <input type="file" id="imageInput" accept="image/*">
            <button onclick="analyzeImage()">Analyze Image</button>
            <div id="imageResult"></div>
        </div>
    </div>
    
    <script>
        async function analyzeURL() {
            const url = document.getElementById('urlInput').value;
            if (!url) return;
            
            const response = await fetch('/api/analyze-url', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({url})
            });
            
            const data = await response.json();
            document.getElementById('urlResult').innerHTML = response.ok ? 
                `<div class="result">
                    <strong>Prediction:</strong> ${data.prediction}<br>
                    <strong>Confidence:</strong> ${data.confidence_score}%<br>
                    <strong>Risk Score:</strong> ${data.risk_score}/100
                </div>` : 
                `<div class="result" style="color:#ff4444;">❌ ${data.error}</div>`;
        }
        
        async function analyzeImage() {
            const fileInput = document.getElementById('imageInput');
            if (!fileInput.files[0]) return;
            
            const formData = new FormData();
            formData.append('image', fileInput.files[0]);
            
            const response = await fetch('/api/analyze-image', {
                method: 'POST',
                body: formData
            });
            
            const data = await response.json();
            document.getElementById('imageResult').innerHTML = response.ok ? 
                `<div class="result">
                    <strong>Prediction:</strong> ${data.prediction}<br>
                    <strong>Confidence:</strong> ${data.confidence_score}%<br>
                    <strong>Risk Score:</strong> ${data.risk_score}/100
                </div>` : 
                `<div class="result" style="color:#ff4444;">❌ ${data.error}</div>`;
        }
        
        async function loadStats() {
            const response = await fetch('/api/dashboard-stats');
            const data = await response.json();
            
            if (response.ok) {
                document.getElementById('totalScans').textContent = data.statistics.total_scans;
                document.getElementById('phishingCount').textContent = data.statistics.phishing_detected;
                document.getElementById('safeCount').textContent = data.statistics.safe_urls;
            }
        }
        
        async function logout() {
            await fetch('/api/logout', {method: 'POST'});
            window.location = '/login';
        }
        
        loadStats();
    </script>
</body>
</html>
"""

# Routes
@app.route('/')
def index():
    return INDEX_HTML

@app.route('/login')
def login_page():
    return LOGIN_HTML

@app.route('/dashboard')
def dashboard():
    return DASHBOARD_HTML

HISTORY_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAI - History</title>
    <link href="https://fonts.googleapis.com/css2?family=Belleza&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Belleza', sans-serif;
            background-color: #000000;
            color: #ffffff;
            min-height: 100vh;
            padding: 20px;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
        }

        .nav {
            background: rgba(255, 255, 255, 0.05);
            padding: 15px;
            margin-bottom: 30px;
            border-radius: 8px;
            display: flex;
            justify-content: center;
            gap: 30px;
        }

        .nav a {
            color: #ffffff;
            text-decoration: none;
            font-size: 1.1rem;
            transition: all 0.3s ease;
            padding: 10px 20px;
            border-radius: 5px;
        }

        .nav a:hover {
            background: rgba(255, 255, 255, 0.1);
            color: #ffffff;
        }

        .card {
            background: rgba(255, 255, 255, 0.05);
            padding: 30px;
            margin: 20px 0;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(255, 255, 255, 0.1);
        }

        h2 {
            font-size: 2rem;
            margin-bottom: 20px;
            font-weight: 400;
            color: #ffffff;
        }

        .stats {
            display: flex;
            gap: 20px;
            margin-bottom: 30px;
            flex-wrap: wrap;
        }

        .stat-box {
            background: rgba(255, 255, 255, 0.05);
            padding: 20px;
            border-radius: 8px;
            flex: 1;
            text-align: center;
            min-width: 200px;
        }

        .stat-box h3 {
            font-size: 1.2rem;
            margin-bottom: 10px;
            color: #ffffff;
        }

        .stat-box div {
            font-size: 2rem;
            font-weight: bold;
            color: #ffffff;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }

        th, td {
            padding: 15px;
            text-align: left;
            border-bottom: 1px solid rgba(255, 255, 255, 0.2);
        }

        th {
            background: rgba(255, 255, 255, 0.1);
            font-weight: 600;
            color: #ffffff;
        }

        .phishing {
            color: #ff4444;
        }

        .legitimate {
            color: #44ff44;
        }

        .empty-state {
            text-align: center;
            padding: 40px;
            color: #808080;
            font-size: 1.2rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="nav">
            <a href="/dashboard">Dashboard</a>
            <a href="/history">History</a>
            <a href="/settings">Settings</a>
            <a href="#" onclick="logout()">Logout</a>
        </div>
        
        <h2>📜 Scan History</h2>
        
        <div class="stats">
            <div class="stat-box">
                <h3>📊 Total Scans</h3>
                <div id="totalScans">0</div>
            </div>
            <div class="stat-box">
                <h3>🚨 Phishing Detected</h3>
                <div id="phishingCount">0</div>
            </div>
            <div class="stat-box">
                <h3>✅ Safe URLs</h3>
                <div id="safeCount">0</div>
            </div>
        </div>
        
        <div class="card">
            <h3>🔍 Scan Results</h3>
            <table>
                <thead>
                    <tr>
                        <th>Type</th>
                        <th>Input</th>
                        <th>Prediction</th>
                        <th>Confidence</th>
                        <th>Risk Score</th>
                        <th>Time</th>
                    </tr>
                </thead>
                <tbody id="historyTable">
                    <tr><td colspan="6" class="empty-state">Loading history...</td></tr>
                </tbody>
            </table>
        </div>
    </div>
    
    <script>
        async function loadHistory() {
            const response = await fetch('/api/history');
            const data = await response.json();
            
            if (response.ok) {
                document.getElementById('totalScans').textContent = data.statistics.total_scans;
                document.getElementById('phishingCount').textContent = data.statistics.phishing_detected;
                document.getElementById('safeCount').textContent = data.statistics.safe_urls;
                
                const table = document.getElementById('historyTable');
                if (data.history.length === 0) {
                    table.innerHTML = '<tr><td colspan="6" class="empty-state">No scans yet. Start analyzing URLs or images!</td></tr>';
                } else {
                    table.innerHTML = data.history.map(scan => `
                        <tr>
                            <td>${scan.input_type}</td>
                            <td>${scan.input_value.substring(0, 50)}${scan.input_value.length > 50 ? '...' : ''}</td>
                            <td class="${scan.prediction.toLowerCase()}">${scan.prediction}</td>
                            <td>${scan.confidence_score}%</td>
                            <td>${scan.risk_score}/100</td>
                            <td>${new Date(scan.timestamp).toLocaleString()}</td>
                        </tr>
                    `).join('');
                }
            }
        }
        
        async function logout() {
            await fetch('/api/logout', {method: 'POST'});
            window.location = '/login';
        }
        
        loadHistory();
    </script>
</body>
</html>
"""

SETTINGS_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAI - Settings</title>
    <link href="https://fonts.googleapis.com/css2?family=Belleza&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Belleza', sans-serif;
            background-color: #000000;
            color: #ffffff;
            min-height: 100vh;
            padding: 20px;
        }

        .container {
            max-width: 800px;
            margin: 0 auto;
        }

        .nav {
            background: rgba(255, 255, 255, 0.05);
            padding: 15px;
            margin-bottom: 30px;
            border-radius: 8px;
            display: flex;
            justify-content: center;
            gap: 30px;
        }

        .nav a {
            color: #ffffff;
            text-decoration: none;
            font-size: 1.1rem;
            transition: all 0.3s ease;
            padding: 10px 20px;
            border-radius: 5px;
        }

        .nav a:hover {
            background: rgba(255, 255, 255, 0.1);
            color: #ffffff;
        }

        .card {
            background: rgba(255, 255, 255, 0.05);
            padding: 30px;
            margin: 20px 0;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(255, 255, 255, 0.1);
        }

        h2 {
            font-size: 2rem;
            margin-bottom: 20px;
            font-weight: 400;
            color: #ffffff;
        }

        input, select {
            width: 100%;
            padding: 15px 20px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            color: #ffffff;
            outline: none;
            transition: all 0.3s ease;
            margin-bottom: 15px;
        }

        input::placeholder {
            color: #808080;
        }

        input:focus, select:focus {
            background-color: rgba(255, 255, 255, 0.08);
            border-color: rgba(255, 255, 255, 0.4);
        }

        button {
            background-color: #ffffff;
            color: #000000;
            border: none;
            padding: 15px 30px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            font-weight: 400;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(255, 255, 255, 0.2);
        }

        button:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.3);
            background-color: #f0f0f0;
        }

        .toggle {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin: 15px 0;
        }

        .toggle label {
            color: #ffffff;
            font-size: 1.1rem;
        }

        .message {
            padding: 15px 20px;
            margin: 15px 0;
            border-radius: 8px;
            font-weight: 600;
        }

        .success {
            background: rgba(40, 167, 69, 0.2);
            color: #28a745;
            border: 1px solid #28a745;
        }

        .error {
            background: rgba(220, 53, 69, 0.2);
            color: #dc3545;
            border: 1px solid #dc3545;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="nav">
            <a href="/dashboard">Dashboard</a>
            <a href="/history">History</a>
            <a href="/settings">Settings</a>
            <a href="#" onclick="logout()">Logout</a>
        </div>
        
        <h2>⚙️ Settings</h2>
        
        <div class="card">
            <h3>👤 Profile Information</h3>
            <input type="text" id="username" placeholder="Username">
            <input type="email" id="email" placeholder="Email">
            <button onclick="updateProfile()">Update Profile</button>
        </div>
        
        <div class="card">
            <h3>🔐 Security</h3>
            <input type="password" id="currentPassword" placeholder="Current Password">
            <input type="password" id="newPassword" placeholder="New Password">
            <button onclick="updatePassword()">Update Password</button>
        </div>
        
        <div class="card">
            <h3>🔔 Notifications</h3>
            <div class="toggle">
                <label>Email Alerts</label>
                <input type="checkbox" id="emailAlerts" checked>
            </div>
            <div class="toggle">
                <label>Weekly Reports</label>
                <input type="checkbox" id="weeklyReports" checked>
            </div>
            <button onclick="updateSettings()">Save Settings</button>
        </div>
        
        <div class="card">
            <h3>🎨 Preferences</h3>
            <div class="toggle">
                <label>Theme</label>
                <select id="theme">
                    <option value="dark">Dark</option>
                    <option value="light">Light</option>
                </select>
            </div>
            <div class="toggle">
                <label>Scan Sensitivity</label>
                <select id="sensitivity">
                    <option value="low">Low</option>
                    <option value="medium" selected>Medium</option>
                    <option value="high">High</option>
                </select>
            </div>
            <button onclick="updateSettings()">Save Preferences</button>
        </div>
        
        <div id="message"></div>
    </div>
    
    <script>
        let currentUser = {};
        
        async function loadSettings() {
            const response = await fetch('/api/settings');
            const data = await response.json();
            
            if (response.ok) {
                currentUser = data.user;
                document.getElementById('username').value = currentUser.username || '';
                document.getElementById('email').value = currentUser.email || '';
                
                const settings = data.settings;
                document.getElementById('emailAlerts').checked = settings.email_alerts_enabled;
                document.getElementById('weeklyReports').checked = settings.weekly_report_enabled;
                document.getElementById('theme').value = settings.theme;
                document.getElementById('sensitivity').value = settings.scan_sensitivity;
            }
        }
        
        async function updateProfile() {
            const username = document.getElementById('username').value;
            const email = document.getElementById('email').value;
            
            const response = await fetch('/api/update-profile', {
                method: 'PUT',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({username, email})
            });
            
            const data = await response.json();
            showMessage(response.ok ? 'success' : 'error', response.ok ? data.message : data.error);
        }
        
        async function updatePassword() {
            const currentPassword = document.getElementById('currentPassword').value;
            const newPassword = document.getElementById('newPassword').value;
            
            if (!currentPassword || !newPassword) {
                showMessage('error', 'Please enter both current and new password');
                return;
            }
            
            const response = await fetch('/api/update-profile', {
                method: 'PUT',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({current_password: currentPassword, new_password: newPassword})
            });
            
            const data = await response.json();
            showMessage(response.ok ? 'success' : 'error', response.ok ? data.message : data.error);
            
            if (response.ok) {
                document.getElementById('currentPassword').value = '';
                document.getElementById('newPassword').value = '';
            }
        }
        
        async function updateSettings() {
            const settings = {
                email_alerts_enabled: document.getElementById('emailAlerts').checked,
                weekly_report_enabled: document.getElementById('weeklyReports').checked,
                theme: document.getElementById('theme').value,
                scan_sensitivity: document.getElementById('sensitivity').value
            };
            
            const response = await fetch('/api/update-settings', {
                method: 'PUT',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(settings)
            });
            
            const data = await response.json();
            showMessage(response.ok ? 'success' : 'error', response.ok ? data.message : data.error);
        }
        
        function showMessage(type, text) {
            const messageDiv = document.getElementById('message');
            messageDiv.innerHTML = `<div class="message ${type}">${text}</div>`;
            setTimeout(() => messageDiv.innerHTML = '', 3000);
        }
        
        async function logout() {
            await fetch('/api/logout', {method: 'POST'});
            window.location = '/login';
        }
        
        loadSettings();
    </script>
</body>
</html>
"""

@app.route('/forgot-password')
def forgot_password_page():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAI - Forgot Password</title>
    <link href="https://fonts.googleapis.com/css2?family=Belleza&display=swap" rel="stylesheet">
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Belleza', sans-serif;
            background-color: #000000;
            color: #ffffff;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 20px;
            overflow-x: hidden;
        }

        .container {
            max-width: 500px;
            width: 100%;
            text-align: center;
            animation: fadeInUp 1s ease-out;
        }

        .logo {
            width: 80px;
            height: 80px;
            margin: 0 auto 30px;
            background: linear-gradient(135deg, #ffffff 0%, #808080 100%);
            clip-path: polygon(50% 0%, 0% 100%, 100% 100%);
            animation: pulse 2s infinite;
            box-shadow: 0 10px 30px rgba(255, 255, 255, 0.1);
        }

        h2 {
            font-size: 2.5rem;
            font-weight: 400;
            margin-bottom: 20px;
            line-height: 1.2;
            text-shadow: 0 2px 10px rgba(255, 255, 255, 0.1);
        }

        .description {
            font-size: 1.1rem;
            color: #b0b0b0;
            margin-bottom: 40px;
            line-height: 1.6;
            max-width: 400px;
            margin-left: auto;
            margin-right: auto;
        }

        .form-group {
            margin-bottom: 20px;
            text-align: left;
        }

        .form-group label {
            display: block;
            margin-bottom: 10px;
            color: #ffffff;
            font-size: 1.1rem;
        }

        input {
            width: 100%;
            padding: 15px 20px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.2);
            border-radius: 8px;
            color: #ffffff;
            outline: none;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(0, 0, 0, 0.3);
        }

        input::placeholder {
            color: #808080;
        }

        input:focus {
            background-color: rgba(255, 255, 255, 0.08);
            border-color: rgba(255, 255, 255, 0.4);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.1);
        }

        .submit-btn {
            background-color: #ffffff;
            color: #000000;
            border: none;
            padding: 15px 40px;
            font-size: 1rem;
            font-family: 'Belleza', sans-serif;
            font-weight: 400;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.3s ease;
            box-shadow: 0 5px 15px rgba(255, 255, 255, 0.2);
            margin-bottom: 30px;
        }

        .submit-btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(255, 255, 255, 0.3);
            background-color: #f0f0f0;
        }

        .submit-btn:active {
            transform: translateY(0);
        }

        .back-link {
            color: #b0b0b0;
            text-decoration: none;
            font-size: 1.1rem;
            transition: all 0.3s ease;
        }

        .back-link:hover {
            color: #ffffff;
        }

        .message {
            padding: 15px 20px;
            margin: 20px 0;
            border-radius: 8px;
            font-weight: 600;
        }

        .success {
            background: rgba(40, 167, 69, 0.2);
            color: #28a745;
            border: 1px solid #28a745;
        }

        .error {
            background: rgba(220, 53, 69, 0.2);
            color: #dc3545;
            border: 1px solid #dc3545;
        }

        @keyframes fadeInUp {
            from {
                opacity: 0;
                transform: translateY(30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes pulse {
            0%, 100% {
                transform: scale(1);
            }
            50% {
                transform: scale(1.05);
            }
        }

        @media (max-width: 768px) {
            h2 {
                font-size: 2rem;
            }
            
            .description {
                font-size: 1rem;
            }
            
            .container {
                max-width: 100%;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo"></div>
        <h2>AegisAI</h2>
        <p class="description">
            Enter your email address and we'll send you a link to reset your password.
        </p>
        
        <form id="forgotPasswordForm">
            <div class="form-group">
                <label for="email">Email Address</label>
                <input type="email" id="email" name="email" placeholder="Enter your email address" required>
            </div>
            
            <button type="submit" class="submit-btn">Send Reset Link</button>
        </form>
        
        <a href="/login" class="back-link">← Back to Login</a>
        
        <div id="message"></div>
    </div>

    <script>
        document.getElementById('forgotPasswordForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            
            const email = document.getElementById('email').value;
            const messageDiv = document.getElementById('message');
            
            if (!email) {
                showMessage('error', 'Please enter your email address');
                return;
            }
            
            try {
                const response = await fetch('/api/forgot-password', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ email: email })
                });
                
                const data = await response.json();
                
                if (response.ok) {
                    showMessage('success', data.message);
                    document.getElementById('email').value = '';
                } else {
                    showMessage('error', data.error);
                }
            } catch (error) {
                showMessage('error', 'Network error. Please try again.');
            }
        });
        
        function showMessage(type, text) {
            const messageDiv = document.getElementById('message');
            messageDiv.innerHTML = `<div class="message ${type}">${text}</div>`;
            
            // Auto-hide success messages after 5 seconds
            if (type === 'success') {
                setTimeout(() => {
                    messageDiv.innerHTML = '';
                }, 5000);
            }
        }
    </script>
</body>
</html>
"""

@app.route('/api/forgot-password', methods=['POST'])
def forgot_password():
    try:
        data = request.get_json()
        email = data.get('email', '').strip().lower()
        
        if not email:
            return jsonify({'error': 'Email address is required'}), 400
        
        # Check if email exists in our users database
        user_found = False
        for username, user_data in users.items():
            if user_data.get('email', '').lower() == email:
                user_found = True
                break
        
        if not user_found:
            return jsonify({'error': 'No account found with this email address'}), 404
        
        # In a real application, you would:
        # 1. Generate a reset token
        # 2. Store it with expiration
        # 3. Send email with reset link
        # For now, we'll just return success
        
        return jsonify({
            'message': 'Password reset link has been sent to your email address. Please check your inbox.'
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to process request'}), 500

@app.route('/history')
def history():
    return HISTORY_HTML

@app.route('/settings')
def settings():
    return SETTINGS_HTML

# API Routes
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        username = data['username'].strip()
        email = data['email'].strip().lower()
        password = data['password']
        
        if len(username) < 3:
            return jsonify({'error': 'Username must be at least 3 characters'}), 400
        
        if len(password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters'}), 400
        
        if username in users:
            return jsonify({'error': 'Username already exists'}), 409
        
        # Create user
        user_id = len(users) + 1
        users[username] = {
            'id': user_id,
            'username': username,
            'email': email,
            'password_hash': generate_password_hash(password)
        }
        
        return jsonify({'message': 'User registered successfully', 'user': {'id': user_id, 'username': username}}), 201
        
    except Exception as e:
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        username = data['username'].strip()
        password = data['password']
        
        user = users.get(username)
        if not user or not check_password_hash(user['password_hash'], password):
            return jsonify({'error': 'Invalid username or password'}), 401
        
        session['user_id'] = user['id']
        session['username'] = username
        
        return jsonify({'message': 'Login successful', 'user': {'id': user['id'], 'username': username}}), 200
        
    except Exception as e:
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logout successful'}), 200

@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        data = request.get_json()
        url = data['url']
        
        # Simple rule-based analysis
        risk_score = 0
        if '@' in url: risk_score += 30
        if not url.startswith('https://'): risk_score += 20
        if any(word in url.lower() for word in ['login', 'secure', 'verify', 'account']):
            risk_score += 25
        
        prediction = 'Phishing' if risk_score >= 30 else 'Legitimate'
        confidence = 0.8 if prediction == 'Phishing' else 0.9
        
        # Save to scans database
        user_id = session['user_id']
        if user_id not in scans:
            scans[user_id] = []
        
        scan_record = {
            'input_type': 'URL',
            'input_value': url,
            'prediction': prediction,
            'confidence_score': round(confidence * 100, 2),
            'risk_score': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        scans[user_id].append(scan_record)
        
        return jsonify({
            'prediction': prediction,
            'confidence_score': round(confidence * 100, 2),
            'risk_score': risk_score
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Analysis failed'}), 500

@app.route('/api/analyze-image', methods=['POST'])
def analyze_image():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        if 'image' not in request.files:
            return jsonify({'error': 'Image file required'}), 400
        
        file = request.files['image']
        
        # Simple simulated analysis
        filename = file.filename.lower()
        risk_score = 50
        if any(word in filename for word in ['login', 'secure', 'verify']):
            risk_score = 80
        
        prediction = 'Phishing' if risk_score >= 40 else 'Legitimate'
        confidence = 0.8 if prediction == 'Phishing' else 0.9
        
        # Save to scans database
        user_id = session['user_id']
        if user_id not in scans:
            scans[user_id] = []
        
        scan_record = {
            'input_type': 'Image',
            'input_value': filename,
            'prediction': prediction,
            'confidence_score': round(confidence * 100, 2),
            'risk_score': risk_score,
            'timestamp': datetime.utcnow().isoformat()
        }
        scans[user_id].append(scan_record)
        
        return jsonify({
            'prediction': prediction,
            'confidence_score': round(confidence * 100, 2),
            'risk_score': risk_score
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Image analysis failed'}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        user_id = session['user_id']
        user_scans = scans.get(user_id, [])
        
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

@app.route('/api/update-settings', methods=['PUT'])
def update_settings():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        data = request.get_json()
        
        # In a real implementation, you'd store these in a separate settings table
        # For now, we'll just return success
        
        settings = {
            'email_alerts_enabled': data.get('email_alerts_enabled', True),
            'weekly_report_enabled': data.get('weekly_report_enabled', True),
            'scan_sensitivity': data.get('scan_sensitivity', 'medium'),
            'theme': data.get('theme', 'dark')
        }
        
        return jsonify({
            'message': 'Settings updated successfully',
            'settings': settings
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Settings update failed', 'details': str(e)}), 500

@app.route('/api/dashboard-stats', methods=['GET'])
def dashboard_stats():
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
            
        return jsonify({
            'statistics': {
                'total_scans': 0,
                'phishing_detected': 0,
                'safe_urls': 0
            }
        }), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch stats'}), 500

if __name__ == '__main__':
    print("🚀 Starting Simple AegisAI...")
    print("🌐 Server: http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
