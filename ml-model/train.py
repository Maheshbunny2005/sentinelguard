#!/usr/bin/env python3
"""
SentinelGuard - ML Anomaly Detection Model
Uses Isolation Forest + Random Forest for intrusion detection
"""

import numpy as np
import pandas as pd
import json
import pickle
import os
from datetime import datetime, timedelta
import random

# ML Libraries
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import warnings
warnings.filterwarnings('ignore')


# ─────────────────────────────────────────────────────────────────────────────
# 1. SYNTHETIC DATASET GENERATION
# ─────────────────────────────────────────────────────────────────────────────

def generate_synthetic_logs(n_samples=50000):
    """Generate labeled synthetic log data for training."""
    
    print(f"📊 Generating {n_samples:,} synthetic log samples...")
    
    endpoints = [
        '/api/login', '/api/users', '/api/data', '/dashboard',
        '/api/config', '/api/products', '/health', '/metrics',
        '/.env', '/etc/passwd', '/wp-admin', '/phpmyadmin',
        '/admin', '/admin/login', '/api/token'
    ]
    
    methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS']
    status_codes = [200, 201, 301, 400, 401, 403, 404, 429, 500]
    
    records = []
    
    for i in range(n_samples):
        rand = random.random()
        
        # Normal traffic (70%)
        if rand < 0.70:
            record = {
                'requests_per_minute': random.randint(1, 8),
                'failed_logins_1min': random.randint(0, 1),
                'status_401_ratio': random.uniform(0, 0.05),
                'status_403_ratio': random.uniform(0, 0.03),
                'status_429_ratio': random.uniform(0, 0.01),
                'unique_endpoints': random.randint(1, 5),
                'is_sensitive_endpoint': 0,
                'has_sql_pattern': 0,
                'has_scanner_ua': 0,
                'response_time_avg': random.randint(50, 500),
                'method_entropy': random.uniform(0, 0.3),
                'is_attack': 0,
                'attack_type': 'normal'
            }
        
        # Brute force (10%)
        elif rand < 0.80:
            record = {
                'requests_per_minute': random.randint(20, 120),
                'failed_logins_1min': random.randint(5, 50),
                'status_401_ratio': random.uniform(0.6, 1.0),
                'status_403_ratio': random.uniform(0, 0.1),
                'status_429_ratio': random.uniform(0, 0.2),
                'unique_endpoints': random.randint(1, 2),
                'is_sensitive_endpoint': 1,
                'has_sql_pattern': 0,
                'has_scanner_ua': random.randint(0, 1),
                'response_time_avg': random.randint(20, 100),
                'method_entropy': random.uniform(0, 0.2),
                'is_attack': 1,
                'attack_type': 'brute_force'
            }
        
        # Port/Dir Scan (8%)
        elif rand < 0.88:
            record = {
                'requests_per_minute': random.randint(30, 200),
                'failed_logins_1min': random.randint(0, 3),
                'status_401_ratio': random.uniform(0, 0.1),
                'status_403_ratio': random.uniform(0.3, 0.8),
                'status_429_ratio': random.uniform(0, 0.1),
                'unique_endpoints': random.randint(10, 50),
                'is_sensitive_endpoint': 1,
                'has_sql_pattern': 0,
                'has_scanner_ua': 1,
                'response_time_avg': random.randint(5, 50),
                'method_entropy': random.uniform(0.5, 1.0),
                'is_attack': 1,
                'attack_type': 'scan'
            }
        
        # SQL Injection (5%)
        elif rand < 0.93:
            record = {
                'requests_per_minute': random.randint(5, 30),
                'failed_logins_1min': random.randint(0, 5),
                'status_401_ratio': random.uniform(0, 0.2),
                'status_403_ratio': random.uniform(0.1, 0.5),
                'status_429_ratio': random.uniform(0, 0.1),
                'unique_endpoints': random.randint(1, 5),
                'is_sensitive_endpoint': 1,
                'has_sql_pattern': 1,
                'has_scanner_ua': random.randint(0, 1),
                'response_time_avg': random.randint(50, 300),
                'method_entropy': random.uniform(0.2, 0.5),
                'is_attack': 1,
                'attack_type': 'sql_injection'
            }
        
        # DDoS (7%)
        else:
            record = {
                'requests_per_minute': random.randint(200, 1000),
                'failed_logins_1min': random.randint(0, 5),
                'status_401_ratio': random.uniform(0, 0.1),
                'status_403_ratio': random.uniform(0, 0.1),
                'status_429_ratio': random.uniform(0.4, 1.0),
                'unique_endpoints': random.randint(1, 10),
                'is_sensitive_endpoint': 0,
                'has_sql_pattern': 0,
                'has_scanner_ua': 0,
                'response_time_avg': random.randint(1, 30),
                'method_entropy': random.uniform(0.1, 0.8),
                'is_attack': 1,
                'attack_type': 'ddos'
            }
        
        records.append(record)
    
    df = pd.DataFrame(records)
    print(f"✅ Dataset generated: {len(df):,} records")
    print(f"   Normal: {(df['is_attack']==0).sum():,} | Attack: {(df['is_attack']==1).sum():,}")
    return df


# ─────────────────────────────────────────────────────────────────────────────
# 2. FEATURE ENGINEERING
# ─────────────────────────────────────────────────────────────────────────────

FEATURE_COLS = [
    'requests_per_minute', 'failed_logins_1min', 'status_401_ratio',
    'status_403_ratio', 'status_429_ratio', 'unique_endpoints',
    'is_sensitive_endpoint', 'has_sql_pattern', 'has_scanner_ua',
    'response_time_avg', 'method_entropy'
]

def preprocess(df):
    """Extract features and scale."""
    X = df[FEATURE_COLS].values
    y = df['is_attack'].values
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    return X_scaled, y, scaler


# ─────────────────────────────────────────────────────────────────────────────
# 3. MODEL TRAINING
# ─────────────────────────────────────────────────────────────────────────────

def train_models(df):
    """Train Isolation Forest + Random Forest ensemble."""
    
    print("\n🤖 Training anomaly detection models...")
    X_scaled, y, scaler = preprocess(df)
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=0.2, random_state=42, stratify=y
    )
    
    # Model 1: Isolation Forest (unsupervised anomaly detection)
    print("  📐 Training Isolation Forest...")
    iso_forest = IsolationForest(
        n_estimators=200,
        contamination=0.30,
        max_features=1.0,
        random_state=42,
        n_jobs=-1
    )
    iso_forest.fit(X_train)
    iso_pred = iso_forest.predict(X_test)
    iso_labels = (iso_pred == -1).astype(int)
    
    # Model 2: Random Forest (supervised classifier)
    print("  🌲 Training Random Forest Classifier...")
    rf_clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=15,
        min_samples_split=5,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    rf_clf.fit(X_train, y_train)
    rf_pred = rf_clf.predict(X_test)
    rf_proba = rf_clf.predict_proba(X_test)[:, 1]
    
    # Print evaluation
    print("\n📊 Random Forest Performance:")
    print(classification_report(y_test, rf_pred, target_names=['Normal', 'Attack']))
    
    print("\n📊 Isolation Forest (F1 vs ground truth):")
    from sklearn.metrics import f1_score, accuracy_score
    print(f"   Accuracy: {accuracy_score(y_test, iso_labels):.3f}")
    print(f"   F1 Score: {f1_score(y_test, iso_labels):.3f}")
    
    # Feature importance
    importances = rf_clf.feature_importances_
    print("\n🔍 Top Features (Random Forest):")
    feat_imp = sorted(zip(FEATURE_COLS, importances), key=lambda x: -x[1])
    for feat, imp in feat_imp[:5]:
        print(f"   {feat:<35} {imp:.4f}")
    
    return iso_forest, rf_clf, scaler


# ─────────────────────────────────────────────────────────────────────────────
# 4. SAVE MODELS
# ─────────────────────────────────────────────────────────────────────────────

def save_models(iso_forest, rf_clf, scaler):
    os.makedirs('models', exist_ok=True)
    
    with open('models/isolation_forest.pkl', 'wb') as f:
        pickle.dump(iso_forest, f)
    with open('models/random_forest.pkl', 'wb') as f:
        pickle.dump(rf_clf, f)
    with open('models/scaler.pkl', 'wb') as f:
        pickle.dump(scaler, f)
    
    # Save feature list for inference
    with open('models/features.json', 'w') as f:
        json.dump({'features': FEATURE_COLS, 'trained_at': datetime.now().isoformat()}, f)
    
    print("\n✅ Models saved to ./models/")


# ─────────────────────────────────────────────────────────────────────────────
# 5. INFERENCE FUNCTION (used by prediction API)
# ─────────────────────────────────────────────────────────────────────────────

def load_models():
    """Load saved models for inference."""
    with open('models/isolation_forest.pkl', 'rb') as f:
        iso_forest = pickle.load(f)
    with open('models/random_forest.pkl', 'rb') as f:
        rf_clf = pickle.load(f)
    with open('models/scaler.pkl', 'rb') as f:
        scaler = pickle.load(f)
    return iso_forest, rf_clf, scaler


def predict(features_dict, iso_forest, rf_clf, scaler):
    """
    Predict risk score for a single log entry.
    
    features_dict: {
        'requests_per_minute': int,
        'failed_logins_1min': int,
        'status_401_ratio': float,
        'status_403_ratio': float,
        'status_429_ratio': float,
        'unique_endpoints': int,
        'is_sensitive_endpoint': 0|1,
        'has_sql_pattern': 0|1,
        'has_scanner_ua': 0|1,
        'response_time_avg': int,
        'method_entropy': float
    }
    
    Returns: {'risk_score': float, 'is_attack': bool, 'confidence': float}
    """
    x = np.array([[features_dict.get(f, 0) for f in FEATURE_COLS]])
    x_scaled = scaler.transform(x)
    
    # RF probability
    rf_proba = rf_clf.predict_proba(x_scaled)[0][1]
    
    # Isolation Forest anomaly score (normalized to 0-1)
    iso_score_raw = iso_forest.decision_function(x_scaled)[0]
    iso_score = 1 - (iso_score_raw - (-0.5)) / 1.0  # Normalize
    iso_score = max(0, min(1, iso_score))
    
    # Ensemble: 60% RF + 40% IsoForest
    risk_score = 0.6 * rf_proba + 0.4 * iso_score
    risk_score = round(min(1.0, max(0.0, risk_score)), 3)
    
    return {
        'risk_score': risk_score,
        'is_attack': risk_score >= 0.5,
        'rf_confidence': round(rf_proba, 3),
        'isolation_score': round(iso_score, 3)
    }


# ─────────────────────────────────────────────────────────────────────────────
# 6. MAIN
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print("=" * 60)
    print("🛡️  SentinelGuard ML Training Pipeline")
    print("=" * 60)
    
    df = generate_synthetic_logs(50000)
    
    # Save dataset
    os.makedirs('data', exist_ok=True)
    df.to_csv('data/training_data.csv', index=False)
    print(f"\n💾 Dataset saved to data/training_data.csv")
    
    iso_forest, rf_clf, scaler = train_models(df)
    save_models(iso_forest, rf_clf, scaler)
    
    # Quick sanity test
    print("\n🧪 Sanity check predictions:")
    test_cases = [
        {"requests_per_minute": 3, "failed_logins_1min": 0, "status_401_ratio": 0,
         "status_403_ratio": 0, "status_429_ratio": 0, "unique_endpoints": 2,
         "is_sensitive_endpoint": 0, "has_sql_pattern": 0, "has_scanner_ua": 0,
         "response_time_avg": 200, "method_entropy": 0.1, "_desc": "Normal traffic"},
        
        {"requests_per_minute": 80, "failed_logins_1min": 30, "status_401_ratio": 0.9,
         "status_403_ratio": 0.05, "status_429_ratio": 0.02, "unique_endpoints": 1,
         "is_sensitive_endpoint": 1, "has_sql_pattern": 0, "has_scanner_ua": 0,
         "response_time_avg": 50, "method_entropy": 0.05, "_desc": "Brute force"},
        
        {"requests_per_minute": 5, "failed_logins_1min": 0, "status_401_ratio": 0.1,
         "status_403_ratio": 0.3, "status_429_ratio": 0, "unique_endpoints": 3,
         "is_sensitive_endpoint": 1, "has_sql_pattern": 1, "has_scanner_ua": 0,
         "response_time_avg": 150, "method_entropy": 0.3, "_desc": "SQL Injection"}
    ]
    
    for case in test_cases:
        desc = case.pop('_desc')
        result = predict(case, iso_forest, rf_clf, scaler)
        status = "🚨 ATTACK" if result['is_attack'] else "✅ Normal"
        print(f"  {desc:<20} Risk: {result['risk_score']:.3f}  {status}")
    
    print("\n✅ Training complete! Models ready for API serving.")
