# AI-Powered Anomalous Login Detection System

A comprehensive machine learning system for detecting suspicious login attempts in cloud environments using unsupervised anomaly detection techniques.

## 🚀 Features

- **Real-time Anomaly Detection**: Uses Isolation Forest and One-Class SVM algorithms
- **Multi-factor Risk Scoring**: Combines geographic, temporal, device, and behavioral patterns
- **Interactive Dashboard**: Streamlit-based visualization and monitoring interface
- **Alert System**: Configurable alerts with MFA triggers and IP blocking
- **Comprehensive Testing**: Simulated attack scenarios and performance evaluation

## 📋 System Components

### 1. Data Simulation (`data_simulation.py`)
- Generates realistic login data using Python Faker
- Simulates normal user behavior patterns
- Creates various attack scenarios (brute force, geographic anomalies, etc.)

### 2. Feature Engineering (`feature_engineering.py`)
- **Geographic Analysis**: Calculates distance-based anomaly scores
- **Temporal Features**: Detects unusual login times and patterns
- **Device Novelty**: Identifies new devices and browser combinations
- **Behavioral Analysis**: Tracks failed attempts and session patterns

### 3. Anomaly Detection (`anomaly_detection_model.py`)
- **Isolation Forest**: Unsupervised anomaly detection
- **One-Class SVM**: Alternative detection algorithm
- **Risk Scoring**: Weighted combination of multiple factors
- **Model Persistence**: Save/load trained models

### 4. Alert System (`alert_system.py`)
- **Real-time Alerts**: Console, email, and Slack notifications
- **MFA Integration**: Automatic multi-factor authentication triggers
- **IP Blocking**: Automatic blocking of suspicious IPs
- **Configurable Thresholds**: Customizable risk levels

### 5. Interactive Dashboard (`dashboard.py`)
- **Real-time Monitoring**: Live visualization of login attempts
- **Geographic Mapping**: World map with risk-colored markers
- **Risk Analytics**: Distribution charts and trend analysis
- **User Analysis**: Individual user behavior tracking

### 6. Testing & Demo (`test_and_demo.py`)
- **Attack Simulation**: Various attack scenario testing
- **Performance Metrics**: Detection rates and false positives
- **Real-time Testing**: Live detection capabilities

## 🛠 Installation

1. **Clone the repository**:
```bash
git clone <repository-url>
cd Intellihack
```

2. **Install dependencies**:
```bash
pip install -r requirements.txt
```

3. **Generate sample data**:
```bash
python data_simulation.py
```

4. **Run feature engineering**:
```bash
python feature_engineering.py
```

5. **Train the model**:
```bash
python anomaly_detection_model.py
```

## 🚀 Quick Start

### Option 1: Run Complete Demo
```bash
python test_and_demo.py
```

### Option 2: Launch Interactive Dashboard
```bash
streamlit run dashboard.py
```

### Option 3: Step-by-Step Execution
```bash
# 1. Generate data
python data_simulation.py

# 2. Engineer features
python feature_engineering.py

# 3. Train model and get predictions
python anomaly_detection_model.py

# 4. Test alert system
python alert_system.py

# 5. Launch dashboard
streamlit run dashboard.py
```

## 📊 Risk Scoring System

The system uses a weighted risk scoring approach:

```
Risk Score = (0.4 × ML Anomaly Score) +
             (0.3 × Geographic Anomaly) +
             (0.2 × Device Novelty) +
             (0.1 × Time Anomaly)
```

### Risk Categories:
- **Safe (0.0 - 0.4)**: Normal login patterns
- **Suspicious (0.4 - 0.7)**: Requires monitoring, triggers MFA
- **High Risk (0.7+)**: Immediate alert, potential IP blocking

## 🔍 Detection Capabilities

### Geographic Anomalies
- Login from unusual locations
- Rapid geographic movement
- Distance-based risk scoring

### Temporal Anomalies
- Logins outside normal hours
- Unusual login frequency
- Weekend/holiday patterns

### Device Anomalies
- New device types
- Unfamiliar browser/OS combinations
- Device fingerprinting

### Behavioral Anomalies
- Brute force attacks
- Failed login patterns
- Session duration anomalies

## 📈 Performance Metrics

The system provides comprehensive performance evaluation:

- **Detection Rate**: Percentage of actual attacks detected
- **False Positive Rate**: Percentage of normal logins flagged
- **Risk Score Distribution**: Statistical analysis of scoring
- **Feature Importance**: Which factors contribute most to detection

## 🎯 Attack Scenarios Tested

1. **Brute Force Attacks**: Multiple failed attempts from same IP
2. **Geographic Anomalies**: Logins from distant locations
3. **Device Anomalies**: New device/browser combinations
4. **Time Anomalies**: Logins at unusual hours
5. **Account Takeover**: Multi-stage attack patterns

## 🔧 Configuration

### Alert System Configuration
```python
config = {
    'risk_thresholds': {
        'suspicious': 0.4,
        'high_risk': 0.7
    },
    'notification_settings': {
        'enable_console_alerts': True,
        'enable_email_alerts': False,
        'alert_cooldown_minutes': 30
    }
}
```

### Model Configuration
```python
detector = LoginAnomalyDetector(
    model_type='isolation_forest',  # or 'one_class_svm'
    contamination=0.1  # Expected anomaly rate
)
```

## 📱 Dashboard Features

- **Real-time Monitoring**: Live login attempt tracking
- **Geographic Visualization**: World map with risk indicators
- **Risk Analytics**: Distribution and trend analysis
- **User Profiling**: Individual user behavior analysis
- **Alert Management**: High-risk login notifications
- **Performance Metrics**: System effectiveness monitoring

## 🔒 Security Features

- **Unsupervised Learning**: No need for labeled attack data
- **Real-time Processing**: Immediate threat detection
- **Configurable Thresholds**: Customizable risk levels
- **Multi-factor Integration**: Automatic MFA triggers
- **IP Blocking**: Automatic suspicious IP management

## 📊 Sample Output

```
🚨 SECURITY ALERT - HIGH RISK LOGIN DETECTED

User ID: user_001
Timestamp: 2024-01-15 14:30:25
Location: China (35.86, 104.20)
IP Address: 192.168.1.100
Device: Mobile - Safari on iOS
Login Result: success

Risk Score: 0.847
Risk Category: High Risk

Explanation: Unusual geographic location; New device/browser combination

Recommended Actions:
- Review login attempt
- Consider requiring MFA
- Monitor for additional suspicious activity
- Check if user was traveling or using new device
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

For questions or issues:
1. Check the documentation
2. Review the demo script
3. Open an issue on GitHub
4. Contact the development team

## 🔮 Future Enhancements

- **Deep Learning Models**: LSTM for sequence-based detection
- **Federated Learning**: Multi-tenant model training
- **API Integration**: RESTful API for real-time detection
- **Mobile App**: Mobile monitoring interface
- **Advanced Analytics**: Machine learning insights and recommendations

---

**Built with ❤️ for cybersecurity and machine learning**
