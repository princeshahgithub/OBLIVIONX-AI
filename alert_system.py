import logging
import os
import smtplib
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import pandas as pd

class AlertSystem:

    def __init__(self, config=None):
        defaults = {'risk_thresholds': {'suspicious': 0.4, 'high_risk': 0.7}, 'email_settings': {'enabled': False, 'smtp_server': os.environ.get('SMTP_SERVER', 'smtp.gmail.com'), 'smtp_port': int(os.environ.get('SMTP_PORT', '587')), 'username': os.environ.get('SMTP_USERNAME', ''), 'password': os.environ.get('SMTP_PASSWORD', ''), 'from_email': os.environ.get('ALERT_FROM_EMAIL', ''), 'to_emails': [value.strip() for value in os.environ.get('ALERT_TO_EMAILS', '').split(',') if value.strip()], 'timeout_seconds': 10}, 'notification_settings': {'enable_console_alerts': True, 'enable_email_alerts': False, 'enable_slack_alerts': False, 'alert_cooldown_minutes': 30}}
        if config:
            for section, values in config.items():
                if isinstance(values, dict) and isinstance(defaults.get(section), dict):
                    defaults[section].update(values)
                else:
                    defaults[section] = values
        self.config = defaults
        thresholds = self.config['risk_thresholds']
        if not 0 <= float(thresholds['suspicious']) < float(thresholds['high_risk']) <= 1:
            raise ValueError('risk thresholds must satisfy 0 <= suspicious < high_risk <= 1')
        cooldown = float(self.config['notification_settings']['alert_cooldown_minutes'])
        if cooldown < 0:
            raise ValueError('alert_cooldown_minutes must be non-negative')
        self.logger = logging.getLogger(__name__)
        self.recent_alerts = {}
        self.recent_high_risk_ips = set()

    def should_alert(self, user_id, risk_score, risk_category):
        if risk_category not in ('Safe', 'Suspicious', 'High Risk'):
            raise ValueError('risk_category must be Safe, Suspicious, or High Risk')
        if not 0 <= float(risk_score) <= 1:
            raise ValueError('risk_score must be between 0 and 1')
        if risk_category == 'Safe':
            return False
        last = self.recent_alerts.get(user_id)
        cooldown = timedelta(minutes=float(self.config['notification_settings']['alert_cooldown_minutes']))
        return last is None or datetime.now() - last >= cooldown

    def generate_alert_message(self, login_data, risk_score, risk_category, explanation):
        required = ['user_id', 'timestamp', 'country', 'latitude', 'longitude', 'ip_address', 'device_type', 'browser', 'os', 'login_result']
        missing = [field for field in required if field not in login_data]
        if missing:
            raise ValueError(f'login_data missing fields: {missing}')
        timestamp = pd.to_datetime(login_data['timestamp'], errors='coerce')
        if pd.isna(timestamp):
            raise ValueError('login_data timestamp must be a valid date-time')
        lines = [f'SECURITY ALERT - {risk_category.upper()} LOGIN DETECTED', '', f'User ID: {login_data["user_id"]}', f'Timestamp: {timestamp.strftime("%Y-%m-%d %H:%M:%S")}', f'Location: {login_data["country"]} ({float(login_data["latitude"]):.2f}, {float(login_data["longitude"]):.2f})', f'IP Address: {login_data["ip_address"]}', f'Device: {login_data["device_type"]} - {login_data["browser"]} on {login_data["os"]}', f'Login Result: {login_data["login_result"]}', '', f'Risk Score: {float(risk_score):.3f}', f'Risk Category: {risk_category}', '', f'Explanation: {explanation}', '', 'Recommended Actions:', '- Review login attempt', '- Consider requiring MFA through your identity provider', '- Monitor for additional suspicious activity', '- Check if user was traveling or using new device', '', 'Note: MFA, IP blocking, and Slack actions are simulated in this synthetic demo and change nothing.']
        return '\n'.join(lines)

    def send_console_alert(self, message):
        if self.config['notification_settings']['enable_console_alerts']:
            print('\n' + '=' * 60)
            print(message)
            print('=' * 60 + '\n')
            return True
        return False

    def send_email_alert(self, message, subject='Security Alert - Suspicious Login'):
        settings = self.config['notification_settings']
        email = self.config['email_settings']
        if not settings['enable_email_alerts'] or not email['enabled']:
            return False
        if not email['to_emails'] or not email['from_email']:
            self.logger.error('Email alerts enabled but sender or recipients are missing')
            return False
        if '\n' in subject or '\r' in subject:
            raise ValueError('email subject must not contain newlines')
        msg = MIMEMultipart()
        msg['From'] = email['from_email']
        msg['To'] = ', '.join(email['to_emails'])
        msg['Subject'] = subject
        msg.attach(MIMEText(message, 'plain'))
        try:
            with smtplib.SMTP(email['smtp_server'], int(email['smtp_port']), timeout=float(email.get('timeout_seconds', 10))) as server:
                server.starttls()
                if email['username']:
                    server.login(email['username'], email['password'])
                server.sendmail(email['from_email'], email['to_emails'], msg.as_string())
        except Exception as exc:
            self.logger.error('Failed to send email alert: %s', exc)
            return False
        self.logger.info('Email alert sent successfully')
        return True

    def send_slack_alert(self, message):
        if self.config['notification_settings'].get('enable_slack_alerts'):
            self.logger.warning('Slack alerts are not implemented in this synthetic demo')
            print('Simulated Slack alert only; no message was sent.')
            return False
        return False

    def trigger_mfa(self, user_id, login_data):
        self.logger.info('Simulated MFA recommendation for user %s', user_id)
        print(f'Simulated MFA recommendation for user {user_id}; no challenge was sent.')
        return False

    def block_suspicious_ip(self, ip_address, reason):
        self.logger.warning('Simulated IP block recommendation for %s: %s', ip_address, reason)
        print(f'Simulated IP block recommendation for {ip_address}; no address was blocked.')
        return False

    def process_login_alert(self, login_data, risk_score, risk_category, explanation):
        user_id = login_data['user_id']
        if not self.should_alert(user_id, risk_score, risk_category):
            return {'alerted': False, 'simulated_actions': []}
        message = self.generate_alert_message(login_data, risk_score, risk_category, explanation)
        self.send_console_alert(message)
        email_sent = self.send_email_alert(message)
        slack_sent = self.send_slack_alert(message)
        simulated = []
        if risk_category in ('Suspicious', 'High Risk'):
            self.trigger_mfa(user_id, login_data)
            simulated.append('mfa_recommendation')
        if risk_category == 'High Risk':
            ip_address = login_data['ip_address']
            if ip_address in self.recent_high_risk_ips:
                self.block_suspicious_ip(ip_address, 'Multiple high-risk login attempts')
                simulated.append('ip_block_recommendation')
            else:
                self.recent_high_risk_ips.add(ip_address)
        self.recent_alerts[user_id] = datetime.now()
        return {'alerted': True, 'email_sent': email_sent, 'slack_sent': slack_sent, 'simulated_actions': simulated}

    def batch_process_alerts(self, df):
        required = ['user_id', 'timestamp', 'country', 'latitude', 'longitude', 'ip_address', 'device_type', 'browser', 'os', 'login_result', 'device_id', 'risk_score', 'risk_category']
        missing = [column for column in required if column not in df.columns]
        if missing:
            raise ValueError(f'alert frame missing columns: {missing}')
        count = 0
        for _, row in df.iterrows():
            if row['risk_category'] == 'Safe':
                continue
            login_data = {field: row[field] for field in required[:11]}
            result = self.process_login_alert(login_data, float(row['risk_score']), row['risk_category'], self.generate_explanation(row))
            count += int(result['alerted'])
        print(f'Processed {count} alerts')
        return count

    def generate_explanation(self, row):
        explanations = []
        if float(row.get('geo_anomaly_score', 0) or 0) > 0.5:
            explanations.append('Unusual geographic location')
        if float(row.get('device_novelty_score', 0) or 0) > 0.5:
            explanations.append('New device/browser combination')
        if float(row.get('brute_force_score', 0) or 0) > 0.5:
            explanations.append('Multiple failed login attempts')
        if int(row.get('is_odd_hour', 0) or 0) == 1:
            explanations.append('Login at unusual time')
        if float(row.get('failed_attempts_30min', 0) or 0) > 3:
            explanations.append('Recent failed login attempts')
        return '; '.join(explanations or ['General suspicious activity pattern'])

    def get_alert_statistics(self, df):
        if 'risk_category' not in df.columns:
            raise ValueError('df missing risk_category')
        total = len(df)
        return {'total_logins': total, 'safe_logins': int((df['risk_category'] == 'Safe').sum()), 'suspicious_logins': int((df['risk_category'] == 'Suspicious').sum()), 'high_risk_logins': int((df['risk_category'] == 'High Risk').sum()), 'alert_rate': float((df['risk_category'] != 'Safe').mean() * 100) if total else 0.0}

def main():
    from anomaly_detection_model import LoginAnomalyDetector
    from data_simulation import LoginDataSimulator
    from feature_engineering import LoginFeatureEngineer
    simulator = LoginDataSimulator()
    frame = simulator.generate_login_data(num_logins=200, days_back=7)
    frame = simulator.add_brute_force_attacks(frame, num_attacks=10)
    engineered = LoginFeatureEngineer().engineer_all_features(frame)
    detector = LoginAnomalyDetector()
    detector.train(engineered)
    scores = detector.predict_anomaly_scores(engineered)
    scorer = detector.make_risk_scorer()
    engineered['risk_score'] = scorer.calculate_risk_score(engineered, scores)
    engineered['risk_category'] = scorer.categorize_risk(engineered['risk_score'].to_numpy())
    alerts = AlertSystem()
    alerts.batch_process_alerts(engineered)
    print(alerts.get_alert_statistics(engineered))
if __name__ == '__main__':
    main()
