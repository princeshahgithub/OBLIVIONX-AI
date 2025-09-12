"""
Anomaly Detection Model for Login Security
Implements Isolation Forest and One-Class SVM for unsupervised anomaly detection
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import warnings
warnings.filterwarnings('ignore')

class LoginAnomalyDetector:
    def __init__(self, model_type='isolation_forest', contamination=0.1):
        """
        Initialize the anomaly detector
        
        Args:
            model_type: 'isolation_forest' or 'one_class_svm'
            contamination: Expected proportion of anomalies in the dataset
        """
        self.model_type = model_type
        self.contamination = contamination
        self.scaler = StandardScaler()
        self.model = None
        self.feature_columns = None
        self.is_fitted = False
        
        if model_type == 'isolation_forest':
            self.model = IsolationForest(
                contamination=contamination,
                random_state=42,
                n_estimators=100
            )
        elif model_type == 'one_class_svm':
            self.model = OneClassSVM(
                nu=contamination,
                kernel='rbf',
                gamma='scale'
            )
        else:
            raise ValueError("Model type must be 'isolation_forest' or 'one_class_svm'")
    
    def prepare_features(self, df, feature_columns=None):
        """
        Prepare features for training/prediction
        
        Args:
            df: DataFrame with login data
            feature_columns: List of columns to use as features
            
        Returns:
            numpy array of features
        """
        if feature_columns is None:
            feature_columns = [
                'hour', 'day_of_week', 'is_weekend', 'is_odd_hour', 'is_business_hours',
                'geo_anomaly_score', 'device_novelty_score', 'brute_force_score',
                'failed_attempts_30min', 'failed_attempts_1hour', 'session_duration_normalized',
                'logins_per_hour', 'frequency_anomaly_score'
            ]
        
        available_features = [col for col in feature_columns if col in df.columns]
        
        if not available_features:
            raise ValueError("No valid feature columns found in the dataframe")
        
        X = df[available_features].fillna(0)
        
        self.feature_columns = available_features
        
        return X.values
    
    def train(self, df, feature_columns=None):
        """
        Train the anomaly detection model
        
        Args:
            df: DataFrame with login data
            feature_columns: List of columns to use as features
        """
        print(f"Training {self.model_type} model...")
        
        X = self.prepare_features(df, feature_columns)
        
        X_scaled = self.scaler.fit_transform(X)
        
        self.model.fit(X_scaled)
        self.is_fitted = True
        
        print(f"Model trained successfully with {X.shape[1]} features")
        print(f"Features used: {self.feature_columns}")
        return self
    
    def predict(self, df):
        """
        Predict anomalies in the given data
        
        Args:
            df: DataFrame with login data
            
        Returns:
            numpy array of predictions (-1 for anomaly, 1 for normal)
        """
        if not self.is_fitted:
            raise ValueError("Model must be trained before making predictions")
        
        X = self.prepare_features(df, self.feature_columns)
        
        X_scaled = self.scaler.transform(X)
        
        predictions = self.model.predict(X_scaled)
        
        return predictions
    
    def predict_anomaly_scores(self, df):
        """
        Predict anomaly scores (higher = more anomalous)
        
        Args:
            df: DataFrame with login data
            
        Returns:
            numpy array of anomaly scores
        """
        if not self.is_fitted:
            raise ValueError("Model must be trained before making predictions")
        
        X = self.prepare_features(df, self.feature_columns)
        
        X_scaled = self.scaler.transform(X)
        
        if self.model_type == 'isolation_forest':
            scores = self.model.decision_function(X_scaled)
            scores = -scores
        else:  # OneClassSVM
            scores = self.model.decision_function(X_scaled)
            scores = -scores
        
        return scores
    
    def evaluate(self, df, true_labels_col='is_anomalous'):
        """
        Evaluate model performance if true labels are available
        
        Args:
            df: DataFrame with login data
            true_labels_col: Column name containing true anomaly labels
        """
        if true_labels_col not in df.columns:
            print("No true labels available for evaluation")
            return
        
        predictions = self.predict(df)
        true_labels = df[true_labels_col].values
        
        pred_binary = (predictions == -1).astype(int)
        
        print("\nModel Evaluation:")
        print("=" * 50)
        print(classification_report(true_labels, pred_binary, 
                                  target_names=['Normal', 'Anomaly']))
        
        print("\nConfusion Matrix:")
        print(confusion_matrix(true_labels, pred_binary))
        
        accuracy = (pred_binary == true_labels).mean()
        print(f"\nAccuracy: {accuracy:.3f}")
    
    def get_feature_importance(self):
        """
        Get feature importance (only available for Isolation Forest)
        
        Returns:
            Dictionary of feature names and their importance scores
        """
        if self.model_type != 'isolation_forest':
            print("Feature importance only available for Isolation Forest")
            return None

        if not self.is_fitted:
            print("Model must be trained first")
            return None

        if not hasattr(self.model, 'feature_importances_'):
            print("Feature importances not available for this IsolationForest version")
            return None

        importances = self.model.feature_importances_
        
        feature_importance = dict(zip(self.feature_columns, importances))
        
        sorted_features = sorted(feature_importance.items(), 
                               key=lambda x: x[1], reverse=True)
        
        return dict(sorted_features)
    
    def save_model(self, filepath):
        """Save the trained model and scaler"""
        if not self.is_fitted:
            raise ValueError("Model must be trained before saving")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns,
            'model_type': self.model_type,
            'contamination': self.contamination
        }
        
        joblib.dump(model_data, filepath)
        print(f"Model saved to {filepath}")
    
    def load_model(self, filepath):
        """Load a trained model and scaler"""
        model_data = joblib.load(filepath)
        
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.feature_columns = model_data['feature_columns']
        self.model_type = model_data['model_type']
        self.contamination = model_data['contamination']
        self.is_fitted = True
        
        print(f"Model loaded from {filepath}")

class RiskScorer:
    """Risk scoring system that combines multiple factors"""
    
    def __init__(self, weights=None):
        """
        Initialize risk scorer with custom weights
        
        Args:
            weights: Dictionary of feature weights
        """
        self.weights = weights or {
            'model_anomaly_score': 0.4,
            'geo_anomaly_score': 0.3,
            'device_novelty_score': 0.2,
            'brute_force_score': 0.1
        }
    
    def calculate_risk_score(self, df, model_scores):
        """
        Calculate final risk scores
        
        Args:
            df: DataFrame with login data
            model_scores: Anomaly scores from ML model
            
        Returns:
            numpy array of risk scores
        """
        model_scores_norm = (model_scores - model_scores.min()) / (model_scores.max() - model_scores.min() + 1e-8)
        
        geo_scores = df.get('geo_anomaly_score', 0).fillna(0).values
        device_scores = df.get('device_novelty_score', 0).fillna(0).values
        brute_force_scores = df.get('brute_force_score', 0).fillna(0).values
        
        risk_scores = (
            self.weights['model_anomaly_score'] * model_scores_norm +
            self.weights['geo_anomaly_score'] * geo_scores +
            self.weights['device_novelty_score'] * device_scores +
            self.weights['brute_force_score'] * brute_force_scores
        )
        
        return risk_scores
    
    def categorize_risk(self, risk_scores):
        """
        Categorize risk scores into levels
        
        Args:
            risk_scores: Array of risk scores
            
        Returns:
            Array of risk categories
        """
        categories = []
        for score in risk_scores:
            if score < 0.4:
                categories.append('Safe')
            elif score < 0.7:
                categories.append('Suspicious')
            else:
                categories.append('High Risk')
        
        return categories

def main():
    """Test the anomaly detection system"""
    from data_simulation import LoginDataSimulator
    from feature_engineering import LoginFeatureEngineer
    
    print("Generating and preparing data...")
    
    simulator = LoginDataSimulator()
    df = simulator.generate_login_data(num_logins=1000, days_back=30)
    df = simulator.add_brute_force_attacks(df, num_attacks=20)
    
    engineer = LoginFeatureEngineer()
    df_engineered = engineer.engineer_all_features(df)
    
    print("\nTraining anomaly detection models...")
    
    detector_if = LoginAnomalyDetector(model_type='isolation_forest', contamination=0.1)
    detector_if.train(df_engineered)
    
    predictions = detector_if.predict(df_engineered)
    anomaly_scores = detector_if.predict_anomaly_scores(df_engineered)
    
    df_engineered['ml_anomaly_prediction'] = predictions
    df_engineered['ml_anomaly_score'] = anomaly_scores
    
    risk_scorer = RiskScorer()
    risk_scores = risk_scorer.calculate_risk_score(df_engineered, anomaly_scores)
    risk_categories = risk_scorer.categorize_risk(risk_scores)
    
    df_engineered['risk_score'] = risk_scores
    df_engineered['risk_category'] = risk_categories
    
    print("\nModel Evaluation:")
    detector_if.evaluate(df_engineered)
    
    print("\nFeature Importance:")
    importance = detector_if.get_feature_importance()
    if importance:
        for feature, score in list(importance.items())[:10]:
            print(f"{feature}: {score:.3f}")
    
    print(f"\nRisk Score Distribution:")
    print(df_engineered['risk_category'].value_counts())
    
    print(f"\nHigh Risk Logins:")
    high_risk = df_engineered[df_engineered['risk_category'] == 'High Risk']
    print(high_risk[['user_id', 'timestamp', 'country', 'risk_score', 'is_anomalous']].head(10))
    
    import os
    os.makedirs('models', exist_ok=True)
    detector_if.save_model('models/login_if.joblib')
    df_engineered.to_csv('login_data_with_predictions.csv', index=False)
    print("\nResults saved to 'login_data_with_predictions.csv'")
    print("Model saved to 'models/login_if.joblib'")

if __name__ == "__main__":
    main()
