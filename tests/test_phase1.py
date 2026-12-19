import os
import sys

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alert_system import AlertSystem
from anomaly_detection_model import LoginAnomalyDetector, RiskScorer
from dashboard_auth import configured_credentials, credentials_match, demo_mode_enabled
from feature_engineering import LoginFeatureEngineer, validate_login_frame
from rest_api import create_app, validate_payload


def login_frame(rows=80):
    rng = np.random.default_rng(7)
    base = pd.Timestamp("2026-01-01 09:00:00")
    return pd.DataFrame({
        "user_id": [f"user_{index % 8:03d}" for index in range(rows)],
        "timestamp": [base + pd.Timedelta(hours=index) for index in range(rows)],
        "ip_address": ["203.0.113.10"] * rows,
        "country": ["US"] * rows,
        "latitude": 39.8 + rng.normal(0, 0.2, rows),
        "longitude": -98.5 + rng.normal(0, 0.2, rows),
        "device_id": ["device-1"] * rows,
        "device_type": ["Desktop"] * rows,
        "browser": ["Chrome"] * rows,
        "os": ["Windows"] * rows,
        "login_result": ["success"] * rows,
        "session_duration": [3600] * rows,
        "is_anomalous": [index % 10 == 0 for index in range(rows)],
    })


def trained_detector():
    featured = LoginFeatureEngineer().engineer_all_features(login_frame())
    detector = LoginAnomalyDetector(contamination=0.1)
    detector.train(featured)
    return detector, featured


def event(**overrides):
    payload = {
        "user_id": "user_001",
        "timestamp": "2026-01-01T03:00:00",
        "ip_address": "203.0.113.10",
        "country": "China",
        "latitude": 35.86,
        "longitude": 104.19,
        "device_id": "new-device",
        "device_type": "Mobile",
        "browser": "Safari",
        "os": "iOS",
        "login_result": "failed",
        "session_duration": 0,
    }
    payload.update(overrides)
    return payload


def test_no_default_credentials_and_demo_flag_is_explicit():
    assert configured_credentials({}, {}) is None
    assert demo_mode_enabled({}, {}) is False
    assert demo_mode_enabled({}, {"OBLIVIONX_DEMO_MODE": "1"}) is True
    configured = configured_credentials(
        {}, {"DASHBOARD_USERNAME": "alice", "DASHBOARD_PASSWORD": "secret"}
    )
    assert credentials_match("alice", "secret", configured)
    assert not credentials_match("alice", "wrong", configured)


def test_single_anomalous_event_does_not_normalize_to_zero():
    detector, _ = trained_detector()
    scorer = detector.make_risk_scorer()
    frame = pd.DataFrame([{
        "geo_anomaly_score": 1.0,
        "device_novelty_score": 1.0,
        "brute_force_score": 1.0,
    }])
    risk = scorer.calculate_risk_score(frame, np.array([2.0]))
    assert risk[0] > 0.9
    assert scorer.categorize_risk(risk) == ["High Risk"]
    normal = scorer.calculate_risk_score(
        pd.DataFrame([{
            "geo_anomaly_score": 0.0,
            "device_novelty_score": 0.0,
            "brute_force_score": 0.0,
        }]),
        np.array([-2.0]),
    )
    assert normal[0] < 0.1


def test_strict_features_and_holdout_metrics():
    detector, featured = trained_detector()
    with pytest.raises(ValueError, match="missing required feature"):
        detector.predict(featured.drop(columns=["hour"]))
    metrics = detector.train_evaluate_holdout(featured)
    assert metrics["train_rows"] + metrics["test_rows"] == len(featured)
    assert metrics["test_rows"] > 0
    importance = detector.get_feature_importance(featured, repeats=1)
    assert set(importance) == set(detector.feature_columns)
    assert sum(importance.values()) == pytest.approx(1.0)


def test_model_integrity_sidecar(tmp_path):
    detector, _ = trained_detector()
    path = tmp_path / "model.joblib"
    detector.save_model(str(path))
    loaded = LoginAnomalyDetector().load_model(str(path))
    assert loaded.is_fitted
    (tmp_path / "model.joblib.sha256").write_text("0" * 64 + "\n")
    with pytest.raises(ValueError, match="integrity"):
        LoginAnomalyDetector().load_model(str(path))


def test_feature_validation_rejects_bad_rows():
    frame = login_frame(4)
    frame.loc[0, "latitude"] = 999
    with pytest.raises(ValueError, match="latitude"):
        validate_login_frame(frame)
    frame = login_frame(4)
    frame.loc[0, "login_result"] = "maybe"
    with pytest.raises(ValueError, match="login_result"):
        validate_login_frame(frame)


def test_api_auth_validation_and_scoring():
    detector, _ = trained_detector()
    app = create_app(detector=detector, api_token="test-token")
    client = app.test_client()
    assert client.get("/health").status_code == 200
    assert client.post("/score", json=event()).status_code == 401
    headers = {"X-API-Key": "test-token"}
    bad = client.post("/score", json=event(latitude=999), headers=headers)
    assert bad.status_code == 400
    assert "latitude" in bad.get_json()["error"]
    missing = event()
    del missing["timestamp"]
    assert client.post("/score", json=missing, headers=headers).status_code == 400
    ok = client.post("/score", json=event(), headers=headers)
    assert ok.status_code == 200
    body = ok.get_json()[0]
    assert body["user_id"] == "user_001"
    assert 0 <= body["risk_score"] <= 1
    assert body["synthetic_demo"] is True
    with pytest.raises(ValueError, match="at most"):
        validate_payload([event()] * 101)


def test_api_without_token_is_not_open():
    detector, _ = trained_detector()
    client = create_app(detector=detector, api_token="").test_client()
    assert client.post("/score", json=event()).status_code == 503


def test_simulated_actions_are_honest():
    alerts = AlertSystem()
    login = {
        "user_id": "user_001",
        "timestamp": "2026-01-01 03:00:00",
        "country": "China",
        "latitude": 35.86,
        "longitude": 104.19,
        "ip_address": "203.0.113.10",
        "device_id": "new-device",
        "device_type": "Mobile",
        "browser": "Safari",
        "os": "iOS",
        "login_result": "failed",
    }
    assert alerts.trigger_mfa("user_001", login) is False
    assert alerts.block_suspicious_ip("203.0.113.10", "test") is False
    result = alerts.process_login_alert(login, 0.9, "High Risk", "test")
    assert result["alerted"] is True
    assert "mfa_recommendation" in result["simulated_actions"]
    assert result["slack_sent"] is False


def test_risk_weights_match_documented_values():
    scorer = RiskScorer()
    assert scorer.weights == {
        "model_anomaly_score": 0.4,
        "geo_anomaly_score": 0.3,
        "device_novelty_score": 0.2,
        "brute_force_score": 0.1,
    }
    with pytest.raises(ValueError, match="sum to 1"):
        RiskScorer(weights={
            "model_anomaly_score": 0.4,
            "geo_anomaly_score": 0.3,
            "device_novelty_score": 0.2,
            "brute_force_score": 0.2,
        })
