"""
Testing and Demonstration Script for Anomalous Login Detection
Simulates various attack scenarios and demonstrates system capabilities
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import time
import random
from data_simulation import LoginDataSimulator
from feature_engineering import LoginFeatureEngineer
from anomaly_detection_model import LoginAnomalyDetector, RiskScorer
from alert_system import AlertSystem

class LoginSecurityTester:
    def __init__(self):
        """Initialize the tester"""
        self.simulator = LoginDataSimulator()
        self.engineer = LoginFeatureEngineer()
        self.detector = None
        self.risk_scorer = RiskScorer()
        self.alert_system = AlertSystem()
        
    def setup_system(self):
        """Setup the complete detection system"""
        print("🔧 Setting up Login Security Detection System...")
        
        print("📊 Generating training data...")
        train_data = self.simulator.generate_login_data(num_logins=2000, days_back=30)
        train_data = self.simulator.add_brute_force_attacks(train_data, num_attacks=50)
        
        print("⚙️ Engineering features...")
        train_data_engineered = self.engineer.engineer_all_features(train_data)
        
        print("🤖 Training anomaly detection model...")
        self.detector = LoginAnomalyDetector(model_type='isolation_forest', contamination=0.1)
        self.detector.train(train_data_engineered)
        
        print("✅ System setup complete!")
        return train_data_engineered
    
    def simulate_normal_user_behavior(self, user_id, num_logins=10):
        """Simulate normal user login behavior"""
        print(f"\n👤 Simulating normal behavior for user {user_id}...")
        
        logins = []
        base_time = datetime.now() - timedelta(days=7)
        
        for i in range(num_logins):
            hour = random.choice([9, 10, 11, 14, 15, 16, 17])
            login_time = base_time + timedelta(days=i//2, hours=hour)
            
            country = 'US'  # Assume user is in US
            lat, lon = self.simulator._generate_coordinates_in_country(country)
            
            login = {
                'user_id': user_id,
                'timestamp': login_time,
                'ip_address': self.simulator.fake.ipv4(),
                'country': country,
                'latitude': lat,
                'longitude': lon,
                'device_id': f"Desktop_{user_id}_main",
                'device_type': 'Desktop',
                'browser': 'Chrome',
                'os': 'Windows',
                'login_result': 'success',
                'session_duration': random.randint(1800, 7200),
                'is_anomalous': False
            }
            
            logins.append(login)
        
        return pd.DataFrame(logins)
    
    def simulate_attack_scenarios(self):
        """Simulate various attack scenarios"""
        print("\n🚨 Simulating Attack Scenarios...")
        
        attacks = []
        
        print("🔨 Simulating Brute Force Attack...")
        brute_force_attacks = self._simulate_brute_force_attack()
        attacks.extend(brute_force_attacks)
        
        print("🌍 Simulating Geographic Anomaly...")
        geo_attacks = self._simulate_geographic_anomaly()
        attacks.extend(geo_attacks)
        
        print("📱 Simulating Device Anomaly...")
        device_attacks = self._simulate_device_anomaly()
        attacks.extend(device_attacks)
        
        print("⏰ Simulating Time Anomaly...")
        time_attacks = self._simulate_time_anomaly()
        attacks.extend(time_attacks)
        
        print("🎭 Simulating Account Takeover...")
        takeover_attacks = self._simulate_account_takeover()
        attacks.extend(takeover_attacks)
        
        return pd.DataFrame(attacks)
    
    def _simulate_brute_force_attack(self):
        """Simulate brute force attack"""
        attacks = []
        user_id = "user_001"
        attack_time = datetime.now() - timedelta(hours=2)
        
        for i in range(8):
            attempt_time = attack_time + timedelta(minutes=i*2)
            
            attack = {
                'user_id': user_id,
                'timestamp': attempt_time,
                'ip_address': self.simulator.fake.ipv4(),
                'country': 'Unknown',
                'latitude': 0,
                'longitude': 0,
                'device_id': f"Unknown_{i}",
                'device_type': 'Unknown',
                'browser': 'Unknown',
                'os': 'Unknown',
                'login_result': 'failed',
                'session_duration': 0,
                'is_anomalous': True
            }
            attacks.append(attack)
        
        return attacks
    
    def _simulate_geographic_anomaly(self):
        """Simulate geographic anomaly (login from far away)"""
        attacks = []
        user_id = "user_002"
        
        attack = {
            'user_id': user_id,
            'timestamp': datetime.now() - timedelta(hours=1),
            'ip_address': self.simulator.fake.ipv4(),
            'country': 'China',
            'latitude': 35.8617,
            'longitude': 104.1954,
            'device_id': f"Mobile_{user_id}_travel",
            'device_type': 'Mobile',
            'browser': 'Safari',
            'os': 'iOS',
            'login_result': 'success',
            'session_duration': 1800,
            'is_anomalous': True
        }
        attacks.append(attack)
        
        return attacks
    
    def _simulate_device_anomaly(self):
        """Simulate device anomaly (new device)"""
        attacks = []
        user_id = "user_003"
        
        attack = {
            'user_id': user_id,
            'timestamp': datetime.now() - timedelta(minutes=30),
            'ip_address': self.simulator.fake.ipv4(),
            'country': 'US',
            'latitude': 39.8283,
            'longitude': -98.5795,
            'device_id': f"Linux_{user_id}_new",
            'device_type': 'Desktop',
            'browser': 'Firefox',
            'os': 'Linux',
            'login_result': 'success',
            'session_duration': 2400,
            'is_anomalous': True
        }
        attacks.append(attack)
        
        return attacks
    
    def _simulate_time_anomaly(self):
        """Simulate time anomaly (login at odd hours)"""
        attacks = []
        user_id = "user_004"
        
        attack = {
            'user_id': user_id,
            'timestamp': datetime.now().replace(hour=3, minute=0, second=0),
            'ip_address': self.simulator.fake.ipv4(),
            'country': 'US',
            'latitude': 39.8283,
            'longitude': -98.5795,
            'device_id': f"Mobile_{user_id}_night",
            'device_type': 'Mobile',
            'browser': 'Chrome',
            'os': 'Android',
            'login_result': 'success',
            'session_duration': 600,
            'is_anomalous': True
        }
        attacks.append(attack)
        
        return attacks
    
    def _simulate_account_takeover(self):
        """Simulate account takeover attempt"""
        attacks = []
        user_id = "user_005"
        
        activities = [
            {
                'timestamp': datetime.now() - timedelta(hours=4),
                'country': 'Russia',
                'device_type': 'Unknown',
                'login_result': 'failed'
            },
            {
                'timestamp': datetime.now() - timedelta(hours=3),
                'country': 'Russia',
                'device_type': 'Unknown',
                'login_result': 'failed'
            },
            {
                'timestamp': datetime.now() - timedelta(hours=2),
                'country': 'Germany',
                'device_type': 'Desktop',
                'login_result': 'success'
            }
        ]
        
        for activity in activities:
            attack = {
                'user_id': user_id,
                'timestamp': activity['timestamp'],
                'ip_address': self.simulator.fake.ipv4(),
                'country': activity['country'],
                'latitude': 0,
                'longitude': 0,
                'device_id': f"Unknown_{user_id}_{activity['device_type']}",
                'device_type': activity['device_type'],
                'browser': 'Unknown',
                'os': 'Unknown',
                'login_result': activity['login_result'],
                'session_duration': 0 if activity['login_result'] == 'failed' else 1800,
                'is_anomalous': True
            }
            attacks.append(attack)
        
        return attacks
    
    def test_real_time_detection(self, test_data):
        """Test real-time detection capabilities"""
        print("\n⚡ Testing Real-Time Detection...")
        
        test_data_engineered = self.engineer.engineer_all_features(test_data)
        
        anomaly_scores = self.detector.predict_anomaly_scores(test_data_engineered)
        risk_scores = self.risk_scorer.calculate_risk_score(test_data_engineered, anomaly_scores)
        risk_categories = self.risk_scorer.categorize_risk(risk_scores)
        
        test_data_engineered['ml_anomaly_score'] = anomaly_scores
        test_data_engineered['risk_score'] = risk_scores
        test_data_engineered['risk_category'] = risk_categories
        
        self.alert_system.batch_process_alerts(test_data_engineered)
        
        return test_data_engineered
    
    def run_comprehensive_demo(self):
        """Run comprehensive demonstration"""
        print("🚀 Starting Comprehensive Login Security Demo")
        print("=" * 60)
        
        train_data = self.setup_system()
        
        print("\n📋 Generating Test Scenarios...")
        
        normal_data = self.simulate_normal_user_behavior("user_normal", 5)
        
        attack_data = self.simulate_attack_scenarios()
        
        test_data = pd.concat([normal_data, attack_data], ignore_index=True)
        test_data = test_data.sort_values('timestamp').reset_index(drop=True)
        
        print(f"Generated {len(test_data)} test logins")
        print(f"Normal logins: {len(normal_data)}")
        print(f"Attack logins: {len(attack_data)}")
        
        results = self.test_real_time_detection(test_data)
        
        self.display_detection_results(results)
        
        self.calculate_performance_metrics(results)
        
        results.to_csv('demo_results.csv', index=False)
        print(f"\n💾 Demo results saved to 'demo_results.csv'")
        
        return results
    
    def display_detection_results(self, results):
        """Display detection results"""
        print("\n📊 Detection Results:")
        print("=" * 40)
        
        risk_dist = results['risk_category'].value_counts()
        print("\nRisk Level Distribution:")
        for category, count in risk_dist.items():
            percentage = count / len(results) * 100
            print(f"  {category}: {count} ({percentage:.1f}%)")
        
        high_risk = results[results['risk_category'] == 'High Risk']
        if len(high_risk) > 0:
            print(f"\n🚨 High-Risk Logins Detected: {len(high_risk)}")
            print("\nHigh-Risk Details:")
            for idx, row in high_risk.iterrows():
                print(f"  User: {row['user_id']}")
                print(f"  Time: {row['timestamp']}")
                print(f"  Location: {row['country']}")
                print(f"  Risk Score: {row['risk_score']:.3f}")
                print(f"  Device: {row['device_type']} - {row['browser']}")
                print("  ---")
        
        suspicious = results[results['risk_category'] == 'Suspicious']
        if len(suspicious) > 0:
            print(f"\n⚠️ Suspicious Logins Detected: {len(suspicious)}")
    
    def calculate_performance_metrics(self, results):
        """Calculate and display performance metrics"""
        print("\n📈 Performance Metrics:")
        print("=" * 30)
        
        total_attacks = len(results[results['is_anomalous'] == True])
        detected_attacks = len(results[
            (results['is_anomalous'] == True) & 
            (results['risk_category'] != 'Safe')
        ])
        
        detection_rate = detected_attacks / total_attacks * 100 if total_attacks > 0 else 0
        print(f"Attack Detection Rate: {detection_rate:.1f}%")
        
        total_normal = len(results[results['is_anomalous'] == False])
        false_positives = len(results[
            (results['is_anomalous'] == False) & 
            (results['risk_category'] != 'Safe')
        ])
        
        false_positive_rate = false_positives / total_normal * 100 if total_normal > 0 else 0
        print(f"False Positive Rate: {false_positive_rate:.1f}%")
        
        avg_risk_score = results['risk_score'].mean()
        print(f"Average Risk Score: {avg_risk_score:.3f}")
        
        print(f"\nRisk Score Statistics:")
        print(f"  Min: {results['risk_score'].min():.3f}")
        print(f"  Max: {results['risk_score'].max():.3f}")
        print(f"  Median: {results['risk_score'].median():.3f}")
        print(f"  Std: {results['risk_score'].std():.3f}")

def main():
    """Run the comprehensive demo"""
    tester = LoginSecurityTester()
    results = tester.run_comprehensive_demo()
    
    print("\n🎉 Demo completed successfully!")
    print("\nTo view the interactive dashboard, run:")
    print("streamlit run dashboard.py")

if __name__ == "__main__":
    main()
