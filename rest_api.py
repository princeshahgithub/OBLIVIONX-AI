import hmac
import os
import pandas as pd
from flask import Flask, jsonify, request
from anomaly_detection_model import LoginAnomalyDetector
from feature_engineering import LoginFeatureEngineer
REQUIRED_FIELDS = {'user_id', 'timestamp', 'ip_address', 'country', 'latitude', 'longitude', 'device_id', 'device_type', 'browser', 'os', 'login_result', 'session_duration'}
STRING_FIELDS = ['user_id', 'ip_address', 'country', 'device_id', 'device_type', 'browser', 'os']
MAX_EVENTS = 100

def validate_payload(payload):
    if isinstance(payload, dict):
        events = [payload]
    elif isinstance(payload, list):
        events = payload
    else:
        raise ValueError('payload must be an object or a list of objects')
    if not events:
        raise ValueError('payload must contain at least one event')
    if len(events) > MAX_EVENTS:
        raise ValueError(f'payload must contain at most {MAX_EVENTS} events')
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError(f'event {index} must be an object')
        missing = sorted(REQUIRED_FIELDS - set(event))
        if missing:
            raise ValueError(f'event {index} missing fields: {missing}')
        for field in STRING_FIELDS:
            if not isinstance(event[field], str) or not event[field].strip():
                raise ValueError(f'event {index} field {field} must be a non-empty string')
        if event['login_result'] not in ('success', 'failed'):
            raise ValueError(f'event {index} login_result must be success or failed')
        for field, low, high in (('latitude', -90, 90), ('longitude', -180, 180), ('session_duration', 0, 86400)):
            value = event[field]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f'event {index} field {field} must be numeric')
            if not low <= float(value) <= high:
                raise ValueError(f'event {index} field {field} must be between {low} and {high}')
        timestamp = pd.to_datetime(event['timestamp'], errors='coerce')
        if pd.isna(timestamp):
            raise ValueError(f'event {index} timestamp must be a valid date-time')
    return events

def create_app(detector=None, engineer=None, api_token=None, model_path=None):
    app = Flask(__name__)
    app.config['MAX_CONTENT_LENGTH'] = 1024 * 1024
    state = {'detector': detector, 'engineer': engineer or LoginFeatureEngineer(), 'token': api_token if api_token is not None else os.environ.get('OBLIVIONX_API_TOKEN'), 'model_path': model_path or os.environ.get('MODEL_PATH', 'models/login_if.joblib')}

    def error(message, status):
        return (jsonify({'error': message}), status)

    def get_detector():
        if state['detector'] is None:
            loaded = LoginAnomalyDetector()
            loaded.load_model(state['model_path'])
            state['detector'] = loaded
        return state['detector']

    @app.get('/health')
    def health():
        return jsonify({'status': 'ok', 'data': 'synthetic demo model'})

    @app.post('/score')
    def score():
        if not state['token']:
            return error('API token is not configured', 503)
        supplied = request.headers.get('X-API-Key', '')
        if not hmac.compare_digest(supplied, str(state['token'])):
            return error('unauthorized', 401)
        if not request.is_json:
            return error('request body must be JSON', 400)
        try:
            events = validate_payload(request.get_json(silent=False))
            frame = pd.DataFrame(events)
            frame['timestamp'] = pd.to_datetime(frame['timestamp'])
            featured = state['engineer'].engineer_all_features(frame)
            active = get_detector()
            scores = active.predict_anomaly_scores(featured)
            scorer = active.make_risk_scorer()
            risks = scorer.calculate_risk_score(featured, scores)
            categories = scorer.categorize_risk(risks)
        except ValueError as exc:
            return error(str(exc), 400)
        except FileNotFoundError:
            return error('model file not found', 503)
        except Exception:
            return error('model could not be loaded; retrain it with the pinned dependencies', 503)
        return jsonify([{'user_id': events[index]['user_id'], 'risk_score': float(risks[index]), 'risk_category': categories[index], 'synthetic_demo': True} for index in range(len(events))])

    @app.errorhandler(413)
    def too_large(_error):
        return error('request body too large', 413)
    return app
app = create_app()
if __name__ == '__main__':
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '8000'))
    print(f'REST scoring API running on http://{host}:{port}')
    app.run(host=host, port=port, debug=False)
