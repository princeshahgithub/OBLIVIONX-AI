"""
Simple Dashboard for Anomalous Login Detection
A lightweight version without complex dependencies
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import json

def load_data():
    """Load the demo results data"""
    try:
        df = pd.read_csv('demo_results.csv')
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        return df
    except FileNotFoundError:
        print("No demo results found. Please run the demo first.")
        return None

def create_summary_report(df):
    """Create a comprehensive summary report"""
    print("🔒 AI-Powered Anomalous Login Detection System")
    print("=" * 60)
    print(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    
    total_logins = len(df)
    safe_logins = len(df[df['risk_category'] == 'Safe'])
    suspicious_logins = len(df[df['risk_category'] == 'Suspicious'])
    high_risk_logins = len(df[df['risk_category'] == 'High Risk'])
    
    print("📊 LOGIN SUMMARY")
    print("-" * 30)
    print(f"Total Logins Analyzed: {total_logins}")
    print(f"Safe Logins: {safe_logins} ({safe_logins/total_logins*100:.1f}%)")
    print(f"Suspicious Logins: {suspicious_logins} ({suspicious_logins/total_logins*100:.1f}%)")
    print(f"High Risk Logins: {high_risk_logins} ({high_risk_logins/total_logins*100:.1f}%)")
    print()
    
    print("📈 RISK SCORE ANALYSIS")
    print("-" * 30)
    print(f"Average Risk Score: {df['risk_score'].mean():.3f}")
    print(f"Median Risk Score: {df['risk_score'].median():.3f}")
    print(f"Max Risk Score: {df['risk_score'].max():.3f}")
    print(f"Min Risk Score: {df['risk_score'].min():.3f}")
    print(f"Standard Deviation: {df['risk_score'].std():.3f}")
    print()
    
    print("🌍 GEOGRAPHIC ANALYSIS")
    print("-" * 30)
    country_counts = df['country'].value_counts()
    print("Top Countries by Login Count:")
    for country, count in country_counts.head(5).items():
        print(f"  {country}: {count} logins")
    print()
    
    print("📱 DEVICE ANALYSIS")
    print("-" * 30)
    device_counts = df['device_type'].value_counts()
    print("Device Types:")
    for device, count in device_counts.items():
        print(f"  {device}: {count} logins")
    print()
    
    print("⏰ TEMPORAL ANALYSIS")
    print("-" * 30)
    df['hour'] = df['timestamp'].dt.hour
    hour_counts = df['hour'].value_counts().sort_index()
    print("Login Activity by Hour:")
    for hour, count in hour_counts.items():
        print(f"  {hour:02d}:00 - {count} logins")
    print()
    
    if high_risk_logins > 0:
        print("🚨 HIGH-RISK LOGIN DETAILS")
        print("-" * 30)
        high_risk = df[df['risk_category'] == 'High Risk'].sort_values('risk_score', ascending=False)
        for idx, row in high_risk.iterrows():
            print(f"User: {row['user_id']}")
            print(f"Time: {row['timestamp']}")
            print(f"Location: {row['country']}")
            print(f"Risk Score: {row['risk_score']:.3f}")
            print(f"Device: {row['device_type']} - {row['browser']}")
            print("---")
        print()
    
    if suspicious_logins > 0:
        print("⚠️ SUSPICIOUS LOGIN DETAILS")
        print("-" * 30)
        suspicious = df[df['risk_category'] == 'Suspicious'].sort_values('risk_score', ascending=False)
        for idx, row in suspicious.head(5).iterrows():
            print(f"User: {row['user_id']}")
            print(f"Time: {row['timestamp']}")
            print(f"Location: {row['country']}")
            print(f"Risk Score: {row['risk_score']:.3f}")
            print(f"Device: {row['device_type']} - {row['browser']}")
            print("---")
        print()
    
    print("🎯 DETECTION PERFORMANCE")
    print("-" * 30)
    
    total_attacks = len(df[df['is_anomalous'] == True])
    detected_attacks = len(df[
        (df['is_anomalous'] == True) & 
        (df['risk_category'] != 'Safe')
    ])
    
    total_normal = len(df[df['is_anomalous'] == False])
    false_positives = len(df[
        (df['is_anomalous'] == False) & 
        (df['risk_category'] != 'Safe')
    ])
    
    detection_rate = detected_attacks / total_attacks * 100 if total_attacks > 0 else 0
    false_positive_rate = false_positives / total_normal * 100 if total_normal > 0 else 0
    
    print(f"Attack Detection Rate: {detection_rate:.1f}%")
    print(f"False Positive Rate: {false_positive_rate:.1f}%")
    print(f"Total Attacks Simulated: {total_attacks}")
    print(f"Attacks Detected: {detected_attacks}")
    print(f"False Alarms: {false_positives}")
    print()
    
    print("🔍 FEATURE ANALYSIS")
    print("-" * 30)
    features = ['geo_anomaly_score', 'device_novelty_score', 'brute_force_score', 
                'failed_attempts_30min', 'is_odd_hour', 'frequency_anomaly_score']
    
    print("Feature Correlation with Risk Score:")
    for feature in features:
        if feature in df.columns:
            corr = abs(df[feature].corr(df['risk_score']))
            print(f"  {feature}: {corr:.3f}")
    print()
    
    print("✅ Analysis Complete!")
    print("=" * 60)

def create_visualizations(df):
    """Create simple visualizations"""
    print("📊 Creating Visualizations...")
    
    plt.style.use('default')
    sns.set_palette("husl")
    
    fig, axes = plt.subplots(2, 2, figsize=(15, 12))
    fig.suptitle('Login Security Analysis Dashboard', fontsize=16, fontweight='bold')
    
    risk_counts = df['risk_category'].value_counts()
    colors = ['#2E8B57', '#FFA500', '#DC143C']
    axes[0, 0].pie(risk_counts.values, labels=risk_counts.index, autopct='%1.1f%%', 
                   colors=colors[:len(risk_counts)])
    axes[0, 0].set_title('Risk Level Distribution')
    
    axes[0, 1].hist(df['risk_score'], bins=20, alpha=0.7, color='skyblue', edgecolor='black')
    axes[0, 1].set_title('Risk Score Distribution')
    axes[0, 1].set_xlabel('Risk Score')
    axes[0, 1].set_ylabel('Frequency')
    
    df['hour'] = df['timestamp'].dt.hour
    hour_counts = df['hour'].value_counts().sort_index()
    axes[1, 0].bar(hour_counts.index, hour_counts.values, color='lightcoral')
    axes[1, 0].set_title('Login Activity by Hour')
    axes[1, 0].set_xlabel('Hour of Day')
    axes[1, 0].set_ylabel('Number of Logins')
    axes[1, 0].set_xticks(range(0, 24, 2))
    
    device_counts = df['device_type'].value_counts()
    axes[1, 1].bar(device_counts.index, device_counts.values, color='lightgreen')
    axes[1, 1].set_title('Logins by Device Type')
    axes[1, 1].set_xlabel('Device Type')
    axes[1, 1].set_ylabel('Number of Logins')
    axes[1, 1].tick_params(axis='x', rotation=45)
    
    plt.tight_layout()
    plt.savefig('login_security_dashboard.png', dpi=300, bbox_inches='tight')
    print("📊 Dashboard visualization saved as 'login_security_dashboard.png'")
    
    return fig

def main():
    """Main function to run the simple dashboard"""
    print("🚀 Starting Simple Login Security Dashboard...")
    
    df = load_data()
    if df is None:
        return
    
    create_summary_report(df)
    
    try:
        create_visualizations(df)
    except Exception as e:
        print(f"⚠️ Could not create visualizations: {e}")
        print("Summary report completed successfully!")
    
    print("\n🎉 Dashboard analysis complete!")
    print("Check 'login_security_dashboard.png' for visualizations.")

if __name__ == "__main__":
    main()
