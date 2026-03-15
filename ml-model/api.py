#!/usr/bin/env python3
"""
SentinelGuard - ML Prediction API Server
Flask server exposing the trained model as REST API
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import numpy as np
import pickle
import json
import os
import time
from datetime import datetime

app = Flask(__name__)
CORS(app)

# Load models on startup
MODEL_DIR = os.path.join(os.path.dirname(__file__), 'models')
iso_forest = rf_clf = scaler = None

def load_models():
    global iso_forest, rf_clf, scaler
    try:
        with open(os.path.join(MODEL_DIR, 'isolation_forest.pkl'), 'rb') as f:
            iso_forest = pickle.load(f)
        with open(os.path.join(MODEL_DIR, 'random_forest.pkl'), 'rb') as f:
            rf_clf = pickle.load(f)
        with open(os.path.join(MODEL_DIR, 'scaler.pkl'), 'rb') as f:
            scaler = pickle.load(f)
        print("✅ Models loaded successfully")
        return True
    except Exception as e:
        print(f"⚠️  Models not found: {e}")
        print("   Run: python train.py to generate models first")
        return False

FEATURE_COLS = [
    'requests_per_minute', 'failed_logins_1min', 'status_401_ratio',
    'status_403_ratio', 'status_429_ratio', 'unique_endpoints',
    'is_sensitive_endpoint', 'has_sql_pattern', 'has_scanner_ua',
    'response_time_avg', 'method_entropy'
]

def predict_single(features_dict):
    """Predict risk score for a single log entry."""
    if not rf_clf or not iso_forest or not scaler:
        return None
    
    x = np.array([[features_dict.get(f, 0) for f in FEATURE_COLS]])
    x_scaled = scaler.transform(x)
    
    rf_proba = rf_clf.predict_proba(x_scaled)[0][1]
    iso_score_raw = iso_forest.decision_function(x_scaled)[0]
    iso_score = max(0, min(1, 1 - (iso_score_raw + 0.5) / 1.0))
    
    risk_score = 0.6 * rf_proba + 0.4 * iso_score
    risk_score = round(min(1.0, max(0.0, risk_score)), 3)
    
    return {
        'risk_score': risk_score,
        'is_attack': risk_score >= 0.5,
        'rf_confidence': round(float(rf_proba), 3),
        'isolation_score': round(float(iso_score), 3),
        'risk_level': (
            'critical' if risk_score >= 0.85 else
            'high' if risk_score >= 0.65 else
            'medium' if risk_score >= 0.4 else
            'low' if risk_score >= 0.2 else 'safe'
        )
    }


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'ok',
        'models_loaded': iso_forest is not None,
        'timestamp': datetime.now().isoformat()
    })


@app.route('/predict', methods=['POST'])
def predict():
    """Single log prediction endpoint."""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'JSON body required'}), 400
    
    if not rf_clf:
        return jsonify({'error': 'Models not loaded. Run train.py first.'}), 503
    
    result = predict_single(data)
    return jsonify(result)


@app.route('/predict/batch', methods=['POST'])
def predict_batch():
    """Batch prediction endpoint."""
    data = request.get_json()
    if not data or not isinstance(data, list):
        return jsonify({'error': 'Array of feature objects required'}), 400
    
    if not rf_clf:
        return jsonify({'error': 'Models not loaded'}), 503
    
    results = []
    for item in data[:100]:  # Cap at 100
        result = predict_single(item)
        results.append(result)
    
    return jsonify({'predictions': results, 'count': len(results)})


@app.route('/model/info', methods=['GET'])
def model_info():
    """Return model metadata."""
    try:
        with open(os.path.join(MODEL_DIR, 'features.json')) as f:
            meta = json.load(f)
    except:
        meta = {'features': FEATURE_COLS}
    
    return jsonify({
        'models': ['IsolationForest', 'RandomForestClassifier'],
        'ensemble': '60% RandomForest + 40% IsolationForest',
        'features': meta.get('features', FEATURE_COLS),
        'trained_at': meta.get('trained_at', 'unknown'),
        'risk_thresholds': {
            'safe': '< 0.2',
            'low': '0.2 - 0.4',
            'medium': '0.4 - 0.65',
            'high': '0.65 - 0.85',
            'critical': '>= 0.85'
        }
    })


if __name__ == '__main__':
    load_models()
    app.run(host='0.0.0.0', port=5001, debug=False)
    print("🧠 ML API Server running on http://localhost:5001")
