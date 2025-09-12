"""
Main Execution Script for AI-Powered Anomalous Login Detection System
Runs the complete pipeline from data generation to dashboard
"""

import sys
import argparse
import pandas as pd
from datetime import datetime
import os

def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='AI-Powered Anomalous Login Detection System')
    parser.add_argument('--mode', choices=['demo', 'dashboard', 'full', 'data-only'], 
                       default='demo', help='Execution mode')
    parser.add_argument('--data-size', type=int, default=2000, 
                       help='Number of login records to generate')
    parser.add_argument('--days', type=int, default=30, 
                       help='Number of days of historical data')
    parser.add_argument('--attacks', type=int, default=50, 
                       help='Number of attack scenarios to simulate')
    
    args = parser.parse_args()
    
    print("AI-Powered Anomalous Login Detection System")
    print("=" * 60)
    print(f"Mode: {args.mode}")
    print(f"Data Size: {args.data_size} logins")
    print(f"Time Range: {args.days} days")
    print(f"Attack Scenarios: {args.attacks}")
    print("=" * 60)
    
    if args.mode == 'data-only':
        run_data_generation(args)
    elif args.mode == 'demo':
        run_demo(args)
    elif args.mode == 'dashboard':
        run_dashboard()
    elif args.mode == 'full':
        run_full_pipeline(args)

def run_data_generation(args):
    """Run only data generation"""
    print("\n Generating Login Data...")
    
    from data_simulation import LoginDataSimulator
    
    simulator = LoginDataSimulator()
    df = simulator.generate_login_data(num_logins=args.data_size, days_back=args.days)
    df = simulator.add_brute_force_attacks(df, num_attacks=args.attacks)
    
    df.to_csv('login_data.csv', index=False)
    print(f"Generated {len(df)} login records")
    print(f"   - Anomalous: {df['is_anomalous'].sum()}")
    print(f"   - Failed: {(df['login_result'] == 'failed').sum()}")
    print("   - Saved to 'login_data.csv'")

def run_demo(args):
    """Run the complete demo"""
    print("\n Running Complete Demo...")
    
    from test_and_demo import LoginSecurityTester
    
    tester = LoginSecurityTester()
    results = tester.run_comprehensive_demo()
    
    print("\n Demo completed successfully!")
    print("\nNext steps:")
    print("1. View results in 'demo_results.csv'")
    print("2. Launch dashboard: streamlit run dashboard.py")
    print("3. Check alert logs in console output")

def run_dashboard():
    """Launch the Streamlit dashboard"""
    print("\nLaunching Interactive Dashboard...")
    
    import subprocess
    import sys
    
    try:
        subprocess.run([sys.executable, "-m", "streamlit", "run", "dashboard.py"], check=True)
    except subprocess.CalledProcessError as e:
        print(f" Error launching dashboard: {e}")
        print("Make sure Streamlit is installed: pip install streamlit")
    except FileNotFoundError:
        print(" Streamlit not found. Install with: pip install streamlit")

def run_full_pipeline(args):
    """Run the complete pipeline step by step"""
    print("\n Running Full Pipeline...")
    
    print("\n1️ Generating Data...")
    run_data_generation(args)
    
    print("\n2️ Engineering Features...")
    from feature_engineering import LoginFeatureEngineer
    
    engineer = LoginFeatureEngineer()
    df = pd.read_csv('login_data.csv')
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df_engineered = engineer.engineer_all_features(df)
    df_engineered.to_csv('login_data_engineered.csv', index=False)
    print(" Features engineered and saved")
    
    print("\n3️ Training Model...")
    from anomaly_detection_model import LoginAnomalyDetector, RiskScorer
    
    detector = LoginAnomalyDetector()
    detector.train(df_engineered)
    
    anomaly_scores = detector.predict_anomaly_scores(df_engineered)
    risk_scorer = RiskScorer()
    risk_scores = risk_scorer.calculate_risk_score(df_engineered, anomaly_scores)
    risk_categories = risk_scorer.categorize_risk(risk_scores)
    
    df_engineered['ml_anomaly_score'] = anomaly_scores
    df_engineered['risk_score'] = risk_scores
    df_engineered['risk_category'] = risk_categories
    
    df_engineered.to_csv('login_data_with_predictions.csv', index=False)
    print(" Model trained and predictions generated")
    
    print("\n4️ Testing Alert System...")
    from alert_system import AlertSystem
    
    alert_system = AlertSystem()
    alert_system.batch_process_alerts(df_engineered)
    print(" Alert system tested")
    
    print("\n5️ Calculating Performance Metrics...")
    calculate_performance_metrics(df_engineered)
    
    print("\n Full pipeline completed!")
    print("\nGenerated files:")
    print("- login_data.csv (raw data)")
    print("- login_data_engineered.csv (with features)")
    print("- login_data_with_predictions.csv (with predictions)")
    
    print("\nNext steps:")
    print("1. Launch dashboard: streamlit run dashboard.py")
    print("2. Review alert logs in console output")

def calculate_performance_metrics(df):
    """Calculate and display performance metrics"""
    print("\n Performance Metrics:")
    print("-" * 30)
    
    total_attacks = len(df[df['is_anomalous'] == True])
    detected_attacks = len(df[
        (df['is_anomalous'] == True) & 
        (df['risk_category'] != 'Safe')
    ])
    
    detection_rate = detected_attacks / total_attacks * 100 if total_attacks > 0 else 0
    print(f"Attack Detection Rate: {detection_rate:.1f}%")
    
    total_normal = len(df[df['is_anomalous'] == False])
    false_positives = len(df[
        (df['is_anomalous'] == False) & 
        (df['risk_category'] != 'Safe')
    ])
    
    false_positive_rate = false_positives / total_normal * 100 if total_normal > 0 else 0
    print(f"False Positive Rate: {false_positive_rate:.1f}%")
    
    risk_dist = df['risk_category'].value_counts()
    print(f"\nRisk Distribution:")
    for category, count in risk_dist.items():
        percentage = count / len(df) * 100
        print(f"  {category}: {count} ({percentage:.1f}%)")
    
    avg_risk_score = df['risk_score'].mean()
    print(f"\nAverage Risk Score: {avg_risk_score:.3f}")

def check_dependencies():
    """Check if all required dependencies are installed"""
    required_packages = [
        'pandas', 'numpy', 'scikit-learn', 'faker', 
        'geopy', 'streamlit', 'plotly', 'folium'
    ]
    
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(package)
    
    if missing_packages:
        print(" Missing required packages:")
        for package in missing_packages:
            print(f"   - {package}")
        print("\nInstall with: pip install -r requirements.txt")
        return False
    
    return True

if __name__ == "__main__":
    if not check_dependencies():
        sys.exit(1)
    
    main()
