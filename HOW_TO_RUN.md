# 🚀 How to Run AegisAI Web Application

## ❌ Problem: Opening HTML Files Directly
You're getting "ERR_FILE_NOT_FOUND" because you're trying to open HTML files directly in the browser. This is a **web application** that needs a **backend server** to work properly.

## ✅ Solution: Run the Flask Server

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Train the ML Model
```bash
python train_model.py
```
*This creates the `aegis_model.pkl` file needed for phishing detection*

### Step 3: Start the Web Server
```bash
python backend_complete.py
```

### Step 4: Open the Application
Open your browser and go to:
```
http://localhost:5000
```

## 🔄 Complete Workflow

```
1. Open Terminal/Command Prompt
2. Navigate to AegisAI folder
3. Run: python backend_complete.py
4. Wait for server to start
5. Open browser to: http://localhost:5000
6. Click "Get Started" → Register/Login
7. Access Dashboard and use features
```

## 📁 What Each Page Does

### Landing Page (http://localhost:5000/)
- Shows AegisAI introduction
- "Get Started" button → Login page
- **No dashboard access without login ✅**

### Login Page (http://localhost:5000/login)
- User login and registration
- Connects to backend API
- Redirects to dashboard after login

### Dashboard (http://localhost:5000/dashboard)
- **Requires login** 🔒
- URL and image analysis
- Real-time phishing detection
- Scan history and statistics

### History (http://localhost:5000/history)
- **Requires login** 🔒
- View all past scans
- Filter and search results

### Settings (http://localhost:5000/settings)
- **Requires login** 🔒
- Update profile and preferences

## 🛡️ Security Features

- ✅ Dashboard requires login
- ✅ All protected pages redirect to login if not authenticated
- ✅ Session management
- ✅ Password hashing
- ✅ API authentication

## 🔧 Troubleshooting

### "Server not starting"
```bash
# Check if port 5000 is in use
netstat -ano | findstr :5000

# Kill process if needed
taskkill /PID <PID> /F
```

### "Model not found"
```bash
# Train the model first
python train_model.py
```

### "Dependencies missing"
```bash
# Install all required packages
pip install -r requirements.txt
```

### "Backend not available"
- Make sure the Flask server is running
- Check terminal for error messages
- Try refreshing the browser

## 🎯 Quick Test

Once server is running, test these URLs:

1. **http://localhost:5000** → Should show landing page
2. **http://localhost:5000/login** → Should show login form
3. **http://localhost:5000/api/health** → Should show JSON response

## 📱 Mobile Access

The application works on mobile too! Just use the same URL:
```
http://localhost:5000
```

---

**Remember**: This is a **web application**, not static HTML files. You **must** run the Flask server to use it! 🚀
