"""
Minimal REST API for scoring login events in real time.
Run: python rest_api.py  (serves on http://localhost:8000)
"""

from flask import Flask, request, jsonify
import pandas as pd
from feature_engineering import LoginFeatureEngineer
from anomaly_detection_model import LoginAnomalyDetector, RiskScorer

app = Flask(__name__)

engineer = LoginFeatureEngineer()
detector = LoginAnomalyDetector()
detector.load_model('models/login_if.joblib')
risk = RiskScorer()


@app.post('/score')
def score():
    payload = request.get_json(force=True)
    if isinstance(payload, dict):
        df = pd.DataFrame([payload])
    else:
        df = pd.DataFrame(payload)

    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df_feat = engineer.engineer_all_features(df)
    scores = detector.predict_anomaly_scores(df_feat)
    risk_scores = risk.calculate_risk_score(df_feat, scores)
    risk_levels = risk.categorize_risk(risk_scores)

    out = []
    for i in range(len(df)):
        out.append({
            'user_id': df.iloc[i].get('user_id'),
            'risk_score': float(risk_scores[i]),
            'risk_category': risk_levels[i]
        })
    return jsonify(out)


if __name__ == '__main__':
    print('REST scoring API running on http://localhost:8000')
    app.run(host='0.0.0.0', port=8000)


