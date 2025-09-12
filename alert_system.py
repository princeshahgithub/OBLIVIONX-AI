"""
Alert System for Anomalous Login Detection
Handles real-time alerting and notification triggers
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import json
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import logging

class AlertSystem:
    def __init__(self, config=None):
        """
        Initialize the alert system
        
        Args:
            config: Dictionary with alert configuration
        """
        self.config = config or {
            'risk_thresholds': {
                'suspicious': 0.4,
                'high_risk': 0.7
            },
            'email_settings': {
                'enabled': False,
                'smtp_server': 'smtp.gmail.com',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'from_email': '',
                'to_emails': []
            },
            'notification_settings': {
                'enable_console_alerts': True,
                'enable_email_alerts': False,
                'enable_slack_alerts': False,
                'alert_cooldown_minutes': 30
            }
        }
        
        logging.basicConfig(level=logging.INFO)
        self.logger = logging.getLogger(__name__)
        
        self.recent_alerts = {}
    
    def should_alert(self, user_id, risk_score, risk_category):
        """
        Determine if an alert should be triggered
        
        Args:
            user_id: User ID
            risk_score: Risk score (0-1)
            risk_category: Risk category (Safe/Suspicious/High Risk)
            
        Returns:
            Boolean indicating if alert should be sent
        """
        if risk_category == 'Safe':
            return False
        
        now = datetime.now()
        if user_id in self.recent_alerts:
            last_alert = self.recent_alerts[user_id]
            cooldown = timedelta(minutes=self.config['notification_settings']['alert_cooldown_minutes'])
            if now - last_alert < cooldown:
                return False
        
        return True
    
    def generate_alert_message(self, login_data, risk_score, risk_category, explanation):
        """
        Generate alert message content
        
        Args:
            login_data: Dictionary with login information
            risk_score: Risk score
            risk_category: Risk category
            explanation: Explanation of why it's flagged
            
        Returns:
            Formatted alert message
        """
        timestamp = login_data['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        
        message = f"""
🚨 SECURITY ALERT - {risk_category.upper()} LOGIN DETECTED

User ID: {login_data['user_id']}
Timestamp: {timestamp}
Location: {login_data['country']} ({login_data['latitude']:.2f}, {login_data['longitude']:.2f})
IP Address: {login_data['ip_address']}
Device: {login_data['device_type']} - {login_data['browser']} on {login_data['os']}
Login Result: {login_data['login_result']}

Risk Score: {risk_score:.3f}
Risk Category: {risk_category}

Explanation: {explanation}

Recommended Actions:
- Review login attempt
- Consider requiring MFA
- Monitor for additional suspicious activity
- Check if user was traveling or using new device
        """
        
        return message.strip()
    
    def send_console_alert(self, message):
        """Send alert to console"""
        if self.config['notification_settings']['enable_console_alerts']:
            print("\n" + "="*60)
            print(message)
            print("="*60 + "\n")
    
    def send_email_alert(self, message, subject="Security Alert - Suspicious Login"):
        """Send email alert"""
        if not self.config['notification_settings']['enable_email_alerts']:
            return
        
        email_config = self.config['email_settings']
        if not email_config['enabled'] or not email_config['to_emails']:
            return
        
        try:
            msg = MIMEMultipart()
            msg['From'] = email_config['from_email']
            msg['To'] = ', '.join(email_config['to_emails'])
            msg['Subject'] = subject
            
            msg.attach(MIMEText(message, 'plain'))
            
            server = smtplib.SMTP(email_config['smtp_server'], email_config['smtp_port'])
            server.starttls()
            server.login(email_config['username'], email_config['password'])
            
            text = msg.as_string()
            server.sendmail(email_config['from_email'], email_config['to_emails'], text)
            server.quit()
            
            self.logger.info("Email alert sent successfully")
            
        except Exception as e:
            self.logger.error(f"Failed to send email alert: {e}")
    
    def trigger_mfa(self, user_id, login_data):
        """
        Trigger Multi-Factor Authentication
        
        Args:
            user_id: User ID
            login_data: Login data dictionary
            
        Returns:
            Boolean indicating if MFA was triggered
        """
        self.logger.info(f"MFA triggered for user {user_id} from {login_data['ip_address']}")
        
        mfa_data = {
            'user_id': user_id,
            'timestamp': datetime.now(),
            'ip_address': login_data['ip_address'],
            'device_id': login_data['device_id'],
            'status': 'pending'
        }
        
        print(f"🔐 MFA Challenge sent to user {user_id}")
        
        return True
    
    def block_suspicious_ip(self, ip_address, reason):
        """
        Block suspicious IP address
        
        Args:
            ip_address: IP address to block
            reason: Reason for blocking
            
        Returns:
            Boolean indicating if IP was blocked
        """
        self.logger.warning(f"IP {ip_address} blocked due to: {reason}")
        
        block_data = {
            'ip_address': ip_address,
            'timestamp': datetime.now(),
            'reason': reason,
            'status': 'blocked'
        }
        
        print(f"🚫 IP {ip_address} blocked: {reason}")
        
        return True
    
    def process_login_alert(self, login_data, risk_score, risk_category, explanation):
        """
        Process a login alert and take appropriate actions
        
        Args:
            login_data: Dictionary with login information
            risk_score: Risk score (0-1)
            risk_category: Risk category
            explanation: Explanation of why it's flagged
        """
        user_id = login_data['user_id']
        
        if not self.should_alert(user_id, risk_score, risk_category):
            return
        
        message = self.generate_alert_message(login_data, risk_score, risk_category, explanation)
        
        self.send_console_alert(message)
        self.send_email_alert(message)
        
        if risk_category == 'High Risk':
            self.trigger_mfa(user_id, login_data)
            
            if hasattr(self, 'recent_high_risk_ips'):
                if login_data['ip_address'] in self.recent_high_risk_ips:
                    self.block_suspicious_ip(login_data['ip_address'], 
                                           "Multiple high-risk login attempts")
                else:
                    self.recent_high_risk_ips = getattr(self, 'recent_high_risk_ips', set())
                    self.recent_high_risk_ips.add(login_data['ip_address'])
            else:
                self.recent_high_risk_ips = {login_data['ip_address']}
        
        elif risk_category == 'Suspicious':
            self.trigger_mfa(user_id, login_data)
        
        self.recent_alerts[user_id] = datetime.now()
        
        self.logger.info(f"Alert processed for user {user_id} - {risk_category}")
    
    def batch_process_alerts(self, df):
        """
        Process alerts for a batch of login data
        
        Args:
            df: DataFrame with login data including risk scores and categories
        """
        print("Processing batch alerts...")
        
        alert_count = 0
        for idx, row in df.iterrows():
            if row['risk_category'] != 'Safe':
                login_data = {
                    'user_id': row['user_id'],
                    'timestamp': row['timestamp'],
                    'country': row['country'],
                    'latitude': row['latitude'],
                    'longitude': row['longitude'],
                    'ip_address': row['ip_address'],
                    'device_type': row['device_type'],
                    'browser': row['browser'],
                    'os': row['os'],
                    'login_result': row['login_result'],
                    'device_id': row['device_id']
                }
                
                explanation = self.generate_explanation(row)
                
                self.process_login_alert(
                    login_data, 
                    row['risk_score'], 
                    row['risk_category'], 
                    explanation
                )
                
                alert_count += 1
        
        print(f"Processed {alert_count} alerts")
    
    def generate_explanation(self, row):
        """
        Generate human-readable explanation for why login was flagged
        
        Args:
            row: DataFrame row with login data
            
        Returns:
            String explanation
        """
        explanations = []
        
        if row.get('geo_anomaly_score', 0) > 0.5:
            explanations.append("Unusual geographic location")
        
        if row.get('device_novelty_score', 0) > 0.5:
            explanations.append("New device/browser combination")
        
        if row.get('brute_force_score', 0) > 0.5:
            explanations.append("Multiple failed login attempts")
        
        if row.get('is_odd_hour', 0) == 1:
            explanations.append("Login at unusual time")
        
        if row.get('failed_attempts_30min', 0) > 3:
            explanations.append("Recent failed login attempts")
        
        if not explanations:
            explanations.append("General suspicious activity pattern")
        
        return "; ".join(explanations)
    
    def get_alert_statistics(self, df):
        """
        Get statistics about alerts generated
        
        Args:
            df: DataFrame with login data
            
        Returns:
            Dictionary with alert statistics
        """
        stats = {
            'total_logins': len(df),
            'safe_logins': len(df[df['risk_category'] == 'Safe']),
            'suspicious_logins': len(df[df['risk_category'] == 'Suspicious']),
            'high_risk_logins': len(df[df['risk_category'] == 'High Risk']),
            'alert_rate': len(df[df['risk_category'] != 'Safe']) / len(df) * 100
        }
        
        return stats

def main():
    """Test the alert system"""
    from data_simulation import LoginDataSimulator
    from feature_engineering import LoginFeatureEngineer
    from anomaly_detection_model import LoginAnomalyDetector, RiskScorer
    
    print("Testing Alert System...")
    
    simulator = LoginDataSimulator()
    df = simulator.generate_login_data(num_logins=200, days_back=7)
    df = simulator.add_brute_force_attacks(df, num_attacks=10)
    
    engineer = LoginFeatureEngineer()
    df_engineered = engineer.engineer_all_features(df)
    
    detector = LoginAnomalyDetector()
    detector.train(df_engineered)
    anomaly_scores = detector.predict_anomaly_scores(df_engineered)
    
    risk_scorer = RiskScorer()
    risk_scores = risk_scorer.calculate_risk_score(df_engineered, anomaly_scores)
    risk_categories = risk_scorer.categorize_risk(risk_scores)
    
    df_engineered['risk_score'] = risk_scores
    df_engineered['risk_category'] = risk_categories
    
    alert_system = AlertSystem()
    
    alert_system.batch_process_alerts(df_engineered)
    
    stats = alert_system.get_alert_statistics(df_engineered)
    print(f"\nAlert Statistics:")
    for key, value in stats.items():
        print(f"{key}: {value}")

if __name__ == "__main__":
    main()
