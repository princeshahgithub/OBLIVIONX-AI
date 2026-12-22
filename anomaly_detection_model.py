import hashlib
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM
DEFAULT_FEATURE_COLUMNS = ['hour', 'day_of_week', 'is_weekend', 'is_odd_hour', 'is_business_hours', 'geo_anomaly_score', 'device_novelty_score', 'brute_force_score', 'failed_attempts_30min', 'failed_attempts_1hour', 'session_duration_normalized', 'logins_per_hour', 'frequency_anomaly_score']
RISK_WEIGHTS = {'model_anomaly_score': 0.4, 'geo_anomaly_score': 0.3, 'device_novelty_score': 0.2, 'brute_force_score': 0.1}

def _sha256_file(filepath):
    digest = hashlib.sha256()
    with open(filepath, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()

class LoginAnomalyDetector:

    def __init__(self, model_type='isolation_forest', contamination=0.1):
        if model_type not in ('isolation_forest', 'one_class_svm'):
            raise ValueError('model_type must be isolation_forest or one_class_svm')
        contamination = float(contamination)
        upper = 0.5 if model_type == 'isolation_forest' else 1.0
        if not 0 < contamination <= upper:
            raise ValueError(f'contamination must be in (0, {upper}] for {model_type}')
        self.model_type = model_type
        self.contamination = contamination
        self.scaler = StandardScaler()
        self.feature_columns = None
        self.is_fitted = False
        self.risk_center = 0.0
        self.risk_scale = 0.1
        if model_type == 'isolation_forest':
            self.model = IsolationForest(contamination=contamination, random_state=42, n_estimators=100)
        else:
            self.model = OneClassSVM(nu=contamination, kernel='rbf', gamma='scale')

    def prepare_features(self, df, feature_columns=None, fitting=False):
        if not isinstance(df, pd.DataFrame):
            raise ValueError('df must be a pandas DataFrame')
        if df.empty:
            raise ValueError('df must contain at least one row')
        columns = list(feature_columns or self.feature_columns or DEFAULT_FEATURE_COLUMNS)
        if not columns or len(set(columns)) != len(columns):
            raise ValueError('feature_columns must be a non-empty list without duplicates')
        missing = [column for column in columns if column not in df.columns]
        if missing:
            raise ValueError(f'missing required feature columns: {missing}')
        try:
            values = df[columns].apply(pd.to_numeric, errors='raise').to_numpy(dtype=float)
        except (TypeError, ValueError) as exc:
            raise ValueError('feature columns must be numeric') from exc
        values = np.where(np.isnan(values), 0.0, values)
        if not np.isfinite(values).all():
            raise ValueError('feature columns must contain finite values')
        if fitting:
            self.feature_columns = columns
        return values

    def train(self, df, feature_columns=None):
        values = self.prepare_features(df, feature_columns, fitting=True)
        scaled = self.scaler.fit_transform(values)
        self.model.fit(scaled)
        self.is_fitted = True
        scores = -self.model.decision_function(scaled)
        self.risk_center = float(np.quantile(scores, 0.9))
        spread = float(np.std(scores))
        self.risk_scale = max(spread, 0.05)
        print(f'Model trained with {values.shape[1]} features on synthetic or supplied data')
        return self

    def _scaled(self, df):
        if not self.is_fitted:
            raise ValueError('model must be trained before prediction')
        return self.scaler.transform(self.prepare_features(df, self.feature_columns))

    def predict(self, df):
        return self.model.predict(self._scaled(df))

    def predict_anomaly_scores(self, df):
        return -self.model.decision_function(self._scaled(df))

    def make_risk_scorer(self):
        return RiskScorer(calibration_center=self.risk_center, calibration_scale=self.risk_scale)

    def evaluate(self, df, true_labels_col='is_anomalous'):
        if true_labels_col not in df.columns:
            raise ValueError(f'missing label column: {true_labels_col}')
        labels = df[true_labels_col].astype(int).to_numpy()
        if not set(np.unique(labels)).issubset({0, 1}):
            raise ValueError('labels must be 0 or 1')
        predicted = (self.predict(df) == -1).astype(int)
        metrics = {'rows': int(len(df)), 'accuracy': float((predicted == labels).mean()), 'confusion_matrix': confusion_matrix(labels, predicted, labels=[0, 1]).tolist()}
        print('Evaluation on supplied rows only; use holdout metrics for generalization')
        print(classification_report(labels, predicted, target_names=['Normal', 'Anomaly'], zero_division=0))
        print(f'Accuracy: {metrics["accuracy"]:.3f}')
        return metrics

    def train_evaluate_holdout(self, df, true_labels_col='is_anomalous', test_size=0.25):
        if true_labels_col not in df.columns:
            raise ValueError(f'missing label column: {true_labels_col}')
        if not 0 < float(test_size) < 1:
            raise ValueError('test_size must be between 0 and 1')
        labels = df[true_labels_col].astype(int)
        stratify = labels if labels.nunique() == 2 and labels.value_counts().min() >= 2 else None
        train_df, test_df = train_test_split(df, test_size=test_size, random_state=42, stratify=stratify)
        holdout = LoginAnomalyDetector(self.model_type, self.contamination)
        holdout.train(train_df, self.feature_columns)
        metrics = holdout.evaluate(test_df, true_labels_col)
        metrics['train_rows'] = int(len(train_df))
        metrics['test_rows'] = int(len(test_df))
        metrics['synthetic_labels'] = True
        return metrics

    def get_feature_importance(self, df=None, repeats=3):
        if not self.is_fitted:
            raise ValueError('model must be trained first')
        if df is None:
            return None
        baseline = float(np.mean(self.predict_anomaly_scores(df)))
        rng = np.random.default_rng(42)
        importance = {}
        for column in self.feature_columns:
            changes = []
            for _ in range(max(1, int(repeats))):
                shuffled = df.copy()
                shuffled[column] = rng.permutation(shuffled[column].to_numpy())
                changes.append(abs(float(np.mean(self.predict_anomaly_scores(shuffled))) - baseline))
            importance[column] = float(np.mean(changes))
        total = sum(importance.values())
        if total > 0:
            importance = {key: value / total for key, value in importance.items()}
        return dict(sorted(importance.items(), key=lambda item: item[1], reverse=True))

    def save_model(self, filepath):
        if not self.is_fitted:
            raise ValueError('model must be trained before saving')
        directory = os.path.dirname(os.path.abspath(filepath))
        os.makedirs(directory, exist_ok=True)
        joblib.dump({'model': self.model, 'scaler': self.scaler, 'feature_columns': self.feature_columns, 'model_type': self.model_type, 'contamination': self.contamination, 'risk_center': self.risk_center, 'risk_scale': self.risk_scale}, filepath)
        with open(f'{filepath}.sha256', 'w', encoding='utf-8') as handle:
            handle.write(_sha256_file(filepath) + '\n')
        print(f'Model and SHA-256 sidecar saved to {filepath}')

    def load_model(self, filepath, allow_unverified=False):
        sidecar = f'{filepath}.sha256'
        if os.path.exists(sidecar):
            expected = open(sidecar, encoding='utf-8').read().strip().split()[0]
            actual = _sha256_file(filepath)
            if expected != actual:
                raise ValueError('model integrity check failed: SHA-256 mismatch')
        elif not allow_unverified:
            raise ValueError('model integrity sidecar missing; refusing to load unverified model')
        data = joblib.load(filepath)
        required = {'model', 'scaler', 'feature_columns', 'model_type', 'contamination'}
        if not isinstance(data, dict) or not required.issubset(data):
            raise ValueError('model file has an unexpected structure')
        if data['model_type'] not in ('isolation_forest', 'one_class_svm'):
            raise ValueError('model file has an unknown model_type')
        if not isinstance(data['feature_columns'], list) or not data['feature_columns']:
            raise ValueError('model file has invalid feature_columns')
        self.model = data['model']
        self.scaler = data['scaler']
        self.feature_columns = list(data['feature_columns'])
        self.model_type = data['model_type']
        self.contamination = float(data['contamination'])
        self.risk_center = float(data.get('risk_center', 0.0))
        self.risk_scale = max(float(data.get('risk_scale', 0.1)), 1e-06)
        self.is_fitted = True
        print(f'Model loaded from {filepath} after integrity verification')
        return self

class RiskScorer:

    def __init__(self, weights=None, calibration_center=0.0, calibration_scale=0.1):
        self.weights = dict(weights or RISK_WEIGHTS)
        if set(self.weights) != set(RISK_WEIGHTS):
            raise ValueError(f'weights must contain exactly {sorted(RISK_WEIGHTS)}')
        if any((float(value) < 0 for value in self.weights.values())):
            raise ValueError('weights must be non-negative')
        if abs(sum((float(value) for value in self.weights.values())) - 1.0) > 1e-09:
            raise ValueError('weights must sum to 1')
        self.calibration_center = float(calibration_center)
        self.calibration_scale = float(calibration_scale)
        if self.calibration_scale <= 0:
            raise ValueError('calibration_scale must be positive')

    def model_component(self, model_scores):
        scores = np.asarray(model_scores, dtype=float)
        if scores.ndim != 1 or len(scores) == 0 or (not np.isfinite(scores).all()):
            raise ValueError('model_scores must be a non-empty finite 1D array')
        z = (scores - self.calibration_center) / self.calibration_scale
        return 1.0 / (1.0 + np.exp(-np.clip(z, -60, 60)))

    def calculate_risk_score(self, df, model_scores):
        component = self.model_component(model_scores)
        if len(df) != len(component):
            raise ValueError('df and model_scores must have the same length')
        columns = ['geo_anomaly_score', 'device_novelty_score', 'brute_force_score']
        missing = [column for column in columns if column not in df.columns]
        if missing:
            raise ValueError(f'missing required risk columns: {missing}')
        parts = {}
        for column in columns:
            values = pd.to_numeric(df[column], errors='raise').fillna(0).to_numpy(dtype=float)
            if not np.isfinite(values).all():
                raise ValueError(f'{column} must contain finite values')
            parts[column] = np.clip(values, 0.0, 1.0)
        risk = self.weights['model_anomaly_score'] * component + self.weights['geo_anomaly_score'] * parts['geo_anomaly_score'] + self.weights['device_novelty_score'] * parts['device_novelty_score'] + self.weights['brute_force_score'] * parts['brute_force_score']
        return np.clip(risk, 0.0, 1.0)

    def categorize_risk(self, risk_scores):
        scores = np.asarray(risk_scores, dtype=float)
        if scores.ndim != 1 or not np.isfinite(scores).all():
            raise ValueError('risk_scores must be a finite 1D array')
        if ((scores < 0) | (scores > 1)).any():
            raise ValueError('risk_scores must be between 0 and 1')
        return ['Safe' if score < 0.4 else 'Suspicious' if score < 0.7 else 'High Risk' for score in scores]

def main():
    from data_simulation import LoginDataSimulator
    from feature_engineering import LoginFeatureEngineer
    simulator = LoginDataSimulator()
    frame = simulator.generate_login_data(num_logins=1000, days_back=30)
    frame = simulator.add_brute_force_attacks(frame, num_attacks=20)
    engineered = LoginFeatureEngineer().engineer_all_features(frame)
    detector = LoginAnomalyDetector(model_type='isolation_forest', contamination=0.1)
    metrics = detector.train_evaluate_holdout(engineered)
    print(f'Synthetic holdout metrics: {metrics}')
    detector.train(engineered)
    scores = detector.predict_anomaly_scores(engineered)
    scorer = detector.make_risk_scorer()
    engineered['ml_anomaly_prediction'] = detector.predict(engineered)
    engineered['ml_anomaly_score'] = scores
    engineered['risk_score'] = scorer.calculate_risk_score(engineered, scores)
    engineered['risk_category'] = scorer.categorize_risk(engineered['risk_score'].to_numpy())
    print(engineered['risk_category'].value_counts().to_string())
    os.makedirs('models', exist_ok=True)
    detector.save_model('models/login_if.joblib')
    engineered.to_csv('login_data_with_predictions.csv', index=False)
    print('Synthetic predictions saved to login_data_with_predictions.csv')
if __name__ == '__main__':
    main()
