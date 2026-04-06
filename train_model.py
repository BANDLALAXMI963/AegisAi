"""
Training script for AegisAI phishing detection model
This script creates and trains a Random Forest model for URL phishing detection
Using 7 key features as specified
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import StandardScaler
import pickle
import os
from utils.feature_extractor import URLFeatureExtractor

def generate_sample_data():
    """Generate sample training data for demonstration"""
    # Sample legitimate URLs
    legitimate_urls = [
        'https://www.google.com',
        'https://www.facebook.com',
        'https://www.amazon.com',
        'https://www.microsoft.com',
        'https://www.apple.com',
        'https://www.github.com',
        'https://www.stackoverflow.com',
        'https://www.wikipedia.org',
        'https://www.reddit.com',
        'https://www.linkedin.com',
        'https://www.youtube.com',
        'https://www.twitter.com',
        'https://www.instagram.com',
        'https://www.netflix.com',
        'https://www.paypal.com',
        'https://www.ebay.com',
        'https://www.medium.com',
        'https://www.quora.com',
        'https://www.pinterest.com',
        'https://www.tumblr.com'
    ]
    
    # Sample phishing URLs (simulated)
    phishing_urls = [
        'http://secure-login-facebook.com',
        'http://paypal-verify.com',
        'http://amazon-security-update.com',
        'http://microsoft-account-verify.com',
        'http://apple-id-check.com',
        'http://github-login-secure.com',
        'http://bankofamerica-online.com',
        'http://chase-secure-login.com',
        'http://wellsfargo-verify.com',
        'http://citibank-online.com',
        'http://google-account-security.com',
        'http://instagram-verify-account.com',
        'http://twitter-security-check.com',
        'http://linkedin-verify.com',
        'http://netflix-account-update.com',
        'http://192.168.1.1/bank-login',
        'http://bit.ly/secure-login',
        'http://tinyurl.com/phishing',
        'http://goo.gl/bank-verify',
        'http://verify-your-account.com'
    ]
    
    # Create dataset
    urls = legitimate_urls + phishing_urls
    labels = [0] * len(legitimate_urls) + [1] * len(phishing_urls)  # 0=legitimate, 1=phishing
    
    return urls, labels

def extract_features_from_urls(urls):
    """Extract features from a list of URLs using the 7-feature extractor"""
    extractor = URLFeatureExtractor()
    features_list = []
    
    for url in urls:
        features = extractor.extract_features(url)
        features_list.append(features)
    
    return np.array(features_list)

def train_model():
    """Train the phishing detection model"""
    print("🚀 Starting AegisAI model training...")
    
    # Generate sample data
    print("📊 Generating sample training data...")
    urls, labels = generate_sample_data()
    
    # Extract features
    print("🔍 Extracting features from URLs...")
    X = extract_features_from_urls(urls)
    y = np.array(labels)
    
    print(f"✅ Extracted {X.shape[1]} features from {X.shape[0]} URLs")
    print("📋 Features:", URLFeatureExtractor().get_feature_names())
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Train Random Forest model
    print("🌲 Training Random Forest model...")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        class_weight='balanced'
    )
    
    rf_model.fit(X_train_scaled, y_train)
    
    # Make predictions
    y_pred = rf_model.predict(X_test_scaled)
    y_pred_proba = rf_model.predict_proba(X_test_scaled)
    
    # Evaluate model
    accuracy = accuracy_score(y_test, y_pred)
    print(f"📈 Model Accuracy: {accuracy:.4f}")
    
    print("\n📋 Classification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    
    print("\n🔍 Feature Importance:")
    feature_names = URLFeatureExtractor().get_feature_names()
    feature_importance = rf_model.feature_importances_
    
    importance_df = pd.DataFrame({
        'feature': feature_names,
        'importance': feature_importance
    }).sort_values('importance', ascending=False)
    
    print(importance_df)
    
    # Save model and scaler
    print("\n💾 Saving model and scaler...")
    
    # Save model
    model_data = {
        'model': rf_model,
        'scaler': scaler,
        'feature_names': feature_names,
        'feature_importance': importance_df.to_dict('records')
    }
    
    with open('aegis_model.pkl', 'wb') as f:
        pickle.dump(model_data, f)
    
    print("✅ Model saved as 'aegis_model.pkl'")
    
    # Test with sample URLs
    print("\n🧪 Testing model with sample URLs...")
    extractor = URLFeatureExtractor()
    
    test_urls = [
        'https://www.google.com',  # Should be legitimate
        'http://secure-login-facebook.com',  # Should be phishing
        'https://github.com/user/repo',  # Should be legitimate
        'http://192.168.1.1/bank-login'  # Should be phishing
    ]
    
    for test_url in test_urls:
        features = extractor.extract_features(test_url)
        features_scaled = scaler.transform(features.reshape(1, -1))
        
        prediction_proba = rf_model.predict_proba(features_scaled)[0]
        prediction = 'Phishing' if prediction_proba[1] > 0.5 else 'Legitimate'
        confidence = max(prediction_proba)
        
        # Calculate risk score
        risk_score = int(min(confidence * 100, 100)) if prediction == 'Phishing' else int((1 - confidence) * 50)
        
        print(f"URL: {test_url}")
        print(f"Features: {features}")
        print(f"Prediction: {prediction} (Confidence: {confidence:.2f})")
        print(f"Risk Score: {risk_score}")
        print("-" * 50)
    
    print("🎉 Model training completed successfully!")
    
    return rf_model, scaler, feature_names

if __name__ == "__main__":
    # Create model if it doesn't exist
    if not os.path.exists('aegis_model.pkl'):
        train_model()
    else:
        print("ℹ️ Model file already exists. Delete 'aegis_model.pkl' to retrain.")
        
        # Load and test existing model
        with open('aegis_model.pkl', 'rb') as f:
            model_data = pickle.load(f)
        
        print("✅ Model loaded successfully!")
        print(f"📊 Model type: {type(model_data['model']).__name__}")
        print(f"🔢 Number of features: {len(model_data['feature_names'])}")
        print(f"📋 Features: {model_data['feature_names']}")
