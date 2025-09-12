"""
Feature Engineering Module for Anomalous Login Detection
Converts raw login data into numerical features for ML models
"""

import pandas as pd
import numpy as np
from geopy.distance import geodesic
from datetime import datetime, timedelta
import warnings
warnings.filterwarnings('ignore')

class LoginFeatureEngineer:
    def __init__(self):
        """Initialize the feature engineer"""
        self.user_profiles = {}
        self.device_fingerprints = {}
        
    def calculate_geo_distance(self, lat1, lon1, lat2, lon2):
        """Calculate distance between two coordinates using Haversine formula"""
        try:
            return geodesic((lat1, lon1), (lat2, lon2)).kilometers
        except:
            return 0
    
    def extract_time_features(self, df):
        """Extract time-based features"""
        df = df.copy()
        
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        df['month'] = df['timestamp'].dt.month
        df['is_weekend'] = df['day_of_week'].isin([5, 6]).astype(int)
        
        df['is_odd_hour'] = ((df['hour'] < 6) | (df['hour'] > 22)).astype(int)
        df['is_business_hours'] = ((df['hour'] >= 9) & (df['hour'] <= 17)).astype(int)
        
        return df
    
    def calculate_geo_anomaly_scores(self, df):
        """Calculate geo-distance based anomaly scores"""
        df = df.copy()
        df['geo_distance'] = 0.0
        df['geo_anomaly_score'] = 0.0
        
        for user_id in df['user_id'].unique():
            user_data = df[df['user_id'] == user_id].copy().sort_values('timestamp')
            
            if len(user_data) > 1:
                for i in range(1, len(user_data)):
                    prev_lat = user_data.iloc[i-1]['latitude']
                    prev_lon = user_data.iloc[i-1]['longitude']
                    curr_lat = user_data.iloc[i]['latitude']
                    curr_lon = user_data.iloc[i]['longitude']
                    
                    distance = self.calculate_geo_distance(prev_lat, prev_lon, curr_lat, curr_lon)
                    
                    idx = user_data.iloc[i].name
                    df.loc[idx, 'geo_distance'] = distance
                    
                    anomaly_score = min(distance / 1000.0, 1.0)
                    df.loc[idx, 'geo_anomaly_score'] = anomaly_score
        
        return df
    
    def calculate_device_novelty(self, df):
        """Calculate device novelty scores"""
        df = df.copy()
        df['device_novelty_score'] = 0.0
        
        for user_id in df['user_id'].unique():
            user_data = df[df['user_id'] == user_id].copy().sort_values('timestamp')
            
            if len(user_data) > 0:
                seen_devices = set()
                
                for i, row in user_data.iterrows():
                    device_id = row['device_id']
                    device_type = row['device_type']
                    browser = row['browser']
                    os = row['os']
                    
                    device_fingerprint = f"{device_type}_{browser}_{os}"
                    
                    if device_fingerprint in seen_devices:
                        novelty_score = 0.0  # Known device
                    else:
                        novelty_score = 1.0  # New device
                        seen_devices.add(device_fingerprint)
                    
                    df.loc[i, 'device_novelty_score'] = novelty_score
        
        return df
    
    def calculate_failed_attempts_features(self, df, window_minutes=30):
        """Calculate features related to failed login attempts"""
        df = df.copy()
        df['failed_attempts_30min'] = 0
        df['failed_attempts_1hour'] = 0
        df['failed_attempts_24hour'] = 0
        df['brute_force_score'] = 0.0
        
        for user_id in df['user_id'].unique():
            user_data = df[df['user_id'] == user_id].copy().sort_values('timestamp')
            
            for i, row in user_data.iterrows():
                current_time = row['timestamp']
                
                failed_30min = len(user_data[
                    (user_data['timestamp'] >= current_time - timedelta(minutes=30)) &
                    (user_data['timestamp'] < current_time) &
                    (user_data['login_result'] == 'failed')
                ])
                
                failed_1hour = len(user_data[
                    (user_data['timestamp'] >= current_time - timedelta(hours=1)) &
                    (user_data['timestamp'] < current_time) &
                    (user_data['login_result'] == 'failed')
                ])
                
                failed_24hour = len(user_data[
                    (user_data['timestamp'] >= current_time - timedelta(hours=24)) &
                    (user_data['timestamp'] < current_time) &
                    (user_data['login_result'] == 'failed')
                ])
                
                df.loc[i, 'failed_attempts_30min'] = failed_30min
                df.loc[i, 'failed_attempts_1hour'] = failed_1hour
                df.loc[i, 'failed_attempts_24hour'] = failed_24hour
                
                brute_force_score = min(failed_30min / 5.0, 1.0)  # Normalize by 5 attempts
                df.loc[i, 'brute_force_score'] = brute_force_score
        
        return df
    
    def calculate_session_features(self, df):
        """Calculate session-related features"""
        df = df.copy()
        df['session_duration_normalized'] = 0.0
        df['is_short_session'] = 0
        df['is_long_session'] = 0
        
        for user_id in df['user_id'].unique():
            user_data = df[df['user_id'] == user_id].copy()
            successful_logins = user_data[user_data['login_result'] == 'success']
            
            if len(successful_logins) > 0:
                typical_duration = successful_logins['session_duration'].median()
                
                for i, row in user_data.iterrows():
                    if row['login_result'] == 'success' and typical_duration > 0:
                        normalized_duration = row['session_duration'] / typical_duration
                        df.loc[i, 'session_duration_normalized'] = normalized_duration
                        
                        if normalized_duration < 0.1:  # Very short session
                            df.loc[i, 'is_short_session'] = 1
                        elif normalized_duration > 3.0:  # Very long session
                            df.loc[i, 'is_long_session'] = 1
        
        return df
    
    def calculate_frequency_features(self, df):
        """Calculate login frequency features"""
        df = df.copy()
        df['logins_per_hour'] = 0.0
        df['logins_per_day'] = 0.0
        df['frequency_anomaly_score'] = 0.0
        
        for user_id in df['user_id'].unique():
            user_data = df[df['user_id'] == user_id].copy().sort_values('timestamp')
            
            if len(user_data) > 1:
                time_diffs = user_data['timestamp'].diff().dt.total_seconds() / 3600  # Convert to hours
                
                for i, (idx, row) in enumerate(user_data.iterrows()):
                    if i > 0:
                        hours_since_last = time_diffs.iloc[i]
                        
                        recent_logins = len(user_data[
                            (user_data['timestamp'] >= row['timestamp'] - timedelta(hours=1)) &
                            (user_data['timestamp'] < row['timestamp'])
                        ])
                        
                        daily_logins = len(user_data[
                            (user_data['timestamp'] >= row['timestamp'] - timedelta(days=1)) &
                            (user_data['timestamp'] < row['timestamp'])
                        ])
                        
                        df.loc[idx, 'logins_per_hour'] = recent_logins
                        df.loc[idx, 'logins_per_day'] = daily_logins
                        
                        if daily_logins > 0:
                            avg_hours_between = 24 / daily_logins
                            if hours_since_last < avg_hours_between * 0.1:  # Much faster than usual
                                df.loc[idx, 'frequency_anomaly_score'] = 1.0
                            else:
                                df.loc[idx, 'frequency_anomaly_score'] = 0.0
        
        return df
    
    def engineer_all_features(self, df):
        """Apply all feature engineering steps"""
        print("Extracting time features...")
        df = self.extract_time_features(df)
        
        print("Calculating geo anomaly scores...")
        df = self.calculate_geo_anomaly_scores(df)
        
        print("Calculating device novelty scores...")
        df = self.calculate_device_novelty(df)
        
        print("Calculating failed attempts features...")
        df = self.calculate_failed_attempts_features(df)
        
        print("Calculating session features...")
        df = self.calculate_session_features(df)
        
        print("Calculating frequency features...")
        df = self.calculate_frequency_features(df)
        
        print("Creating composite features...")
        df['composite_anomaly_score'] = (
            df['geo_anomaly_score'] * 0.3 +
            df['device_novelty_score'] * 0.2 +
            df['brute_force_score'] * 0.3 +
            df['frequency_anomaly_score'] * 0.2
        )
        
        df['risk_level'] = pd.cut(
            df['composite_anomaly_score'],
            bins=[0, 0.3, 0.6, 1.0],
            labels=['Low', 'Medium', 'High'],
            include_lowest=True
        )
        
        return df
    
    def get_feature_columns(self):
        """Return list of engineered feature columns"""
        return [
            'hour', 'day_of_week', 'month', 'is_weekend',
            'is_odd_hour', 'is_business_hours',
            'geo_distance', 'geo_anomaly_score',
            'device_novelty_score',
            'failed_attempts_30min', 'failed_attempts_1hour', 'failed_attempts_24hour',
            'brute_force_score',
            'session_duration_normalized', 'is_short_session', 'is_long_session',
            'logins_per_hour', 'logins_per_day', 'frequency_anomaly_score',
            'composite_anomaly_score'
        ]

def main():
    """Test the feature engineering pipeline"""
    from data_simulation import LoginDataSimulator
    
    print("Loading sample data...")
    simulator = LoginDataSimulator()
    df = simulator.generate_login_data(num_logins=500, days_back=7)
    
    print("Engineering features...")
    engineer = LoginFeatureEngineer()
    df_engineered = engineer.engineer_all_features(df)
    
    print(f"Original features: {len(df.columns)}")
    print(f"Engineered features: {len(df_engineered.columns)}")
    print(f"New feature columns: {len(engineer.get_feature_columns())}")
    
    print("\nSample engineered data:")
    feature_cols = engineer.get_feature_columns()
    print(df_engineered[['user_id', 'timestamp', 'country'] + feature_cols[:5]].head())
    
    df_engineered.to_csv('login_data_engineered.csv', index=False)
    print("\nEngineered data saved to 'login_data_engineered.csv'")

if __name__ == "__main__":
    main()
