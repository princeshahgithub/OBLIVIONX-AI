"""
Web-based Dashboard for Login Security
Simple Flask-based dashboard as an alternative to Streamlit
"""

from flask import Flask, render_template_string, jsonify
import pandas as pd
import json
from datetime import datetime
import plotly.graph_objects as go
import plotly.utils

app = Flask(__name__)

def load_data():
    """Load the demo results data"""
    try:
        df = pd.read_csv('demo_results.csv')
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        return df
    except FileNotFoundError:
        return None

@app.route('/')
def dashboard():
    """Main dashboard page"""
    df = load_data()
    if df is None:
        return "No data available. Please run the demo first."
    
    total_logins = len(df)
    safe_logins = len(df[df['risk_category'] == 'Safe'])
    suspicious_logins = len(df[df['risk_category'] == 'Suspicious'])
    high_risk_logins = len(df[df['risk_category'] == 'High Risk'])
    
    risk_dist = df['risk_category'].value_counts().to_dict()
    
    country_data = df['country'].value_counts().head(10).to_dict()
    
    device_data = df['device_type'].value_counts().to_dict()
    
    df['hour'] = df['timestamp'].dt.hour
    hour_data = df['hour'].value_counts().sort_index().to_dict()
    
    risk_scores = df['risk_score'].tolist()
    
    high_risk_data = df[df['risk_category'] == 'High Risk'].to_dict('records')
    suspicious_data = df[df['risk_category'] == 'Suspicious'].to_dict('records')
    
    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
    <title>Login Security Dashboard</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px; }
        .stats { display: flex; gap: 20px; margin-bottom: 20px; }
        .stat-card { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); flex: 1; text-align: center; }
        .stat-number { font-size: 2em; font-weight: bold; color: #333; }
        .stat-label { color: #666; margin-top: 5px; }
        .charts { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }
        .chart { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .table-container { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #f8f9fa; font-weight: bold; }
        .high-risk { color: #dc3545; font-weight: bold; }
        .suspicious { color: #ffc107; font-weight: bold; }
        .safe { color: #28a745; font-weight: bold; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Login Security Dashboard</h1>
        <p>Real-time monitoring of anomalous login attempts</p>
    </div>
    
    <div class="stats">
        <div class="stat-card">
            <div class="stat-number">{{ total_logins }}</div>
            <div class="stat-label">Total Logins</div>
        </div>
        <div class="stat-card">
            <div class="stat-number safe">{{ safe_logins }}</div>
            <div class="stat-label">Safe Logins</div>
        </div>
        <div class="stat-card">
            <div class="stat-number suspicious">{{ suspicious_logins }}</div>
            <div class="stat-label">Suspicious</div>
        </div>
        <div class="stat-card">
            <div class="stat-number high-risk">{{ high_risk_logins }}</div>
            <div class="stat-label">High Risk</div>
        </div>
    </div>
    
    <div class="charts">
        <div class="chart">
            <h3>Risk Level Distribution</h3>
            <div id="riskChart"></div>
        </div>
        <div class="chart">
            <h3>Login Activity by Hour</h3>
            <div id="hourChart"></div>
        </div>
    </div>
    
    <div class="charts">
        <div class="chart">
            <h3>Top Countries</h3>
            <div id="countryChart"></div>
        </div>
        <div class="chart">
            <h3>Device Types</h3>
            <div id="deviceChart"></div>
        </div>
    </div>
    
    <div class="table-container">
        <h3>High-Risk Login Attempts</h3>
        <table>
            <thead>
                <tr>
                    <th>User ID</th>
                    <th>Timestamp</th>
                    <th>Country</th>
                    <th>Risk Score</th>
                    <th>Device</th>
                </tr>
            </thead>
            <tbody>
                {% for login in high_risk_data %}
                <tr>
                    <td>{{ login.user_id }}</td>
                    <td>{{ login.timestamp }}</td>
                    <td>{{ login.country }}</td>
                    <td class="high-risk">{{ "%.3f"|format(login.risk_score) }}</td>
                    <td>{{ login.device_type }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
    
    <div class="table-container">
        <h3>Suspicious Login Attempts</h3>
        <table>
            <thead>
                <tr>
                    <th>User ID</th>
                    <th>Timestamp</th>
                    <th>Country</th>
                    <th>Risk Score</th>
                    <th>Device</th>
                </tr>
            </thead>
            <tbody>
                {% for login in suspicious_data[:10] %}
                <tr>
                    <td>{{ login.user_id }}</td>
                    <td>{{ login.timestamp }}</td>
                    <td>{{ login.country }}</td>
                    <td class="suspicious">{{ "%.3f"|format(login.risk_score) }}</td>
                    <td>{{ login.device_type }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>

    <script>
        // Risk distribution pie chart
        var riskData = [{
            values: {{ risk_dist.values() | list }},
            labels: {{ risk_dist.keys() | list }},
            type: 'pie',
            marker: {
                colors: ['#28a745', '#ffc107', '#dc3545']
            }
        }];
        
        var riskLayout = {
            height: 400,
            showlegend: true
        };
        
        Plotly.newPlot('riskChart', riskData, riskLayout);
        
        // Hour activity bar chart
        var hourData = [{
            x: {{ hour_data.keys() | list }},
            y: {{ hour_data.values() | list }},
            type: 'bar',
            marker: {color: '#007bff'}
        }];
        
        var hourLayout = {
            height: 400,
            xaxis: {title: 'Hour of Day'},
            yaxis: {title: 'Number of Logins'}
        };
        
        Plotly.newPlot('hourChart', hourData, hourLayout);
        
        // Country bar chart
        var countryData = [{
            x: {{ country_data.keys() | list }},
            y: {{ country_data.values() | list }},
            type: 'bar',
            marker: {color: '#17a2b8'}
        }];
        
        var countryLayout = {
            height: 400,
            xaxis: {title: 'Country'},
            yaxis: {title: 'Number of Logins'}
        };
        
        Plotly.newPlot('countryChart', countryData, countryLayout);
        
        // Device bar chart
        var deviceData = [{
            x: {{ device_data.keys() | list }},
            y: {{ device_data.values() | list }},
            type: 'bar',
            marker: {color: '#6f42c1'}
        }];
        
        var deviceLayout = {
            height: 400,
            xaxis: {title: 'Device Type'},
            yaxis: {title: 'Number of Logins'}
        };
        
        Plotly.newPlot('deviceChart', deviceData, deviceLayout);
    </script>
</body>
</html>
    """, 
    total_logins=total_logins,
    safe_logins=safe_logins,
    suspicious_logins=suspicious_logins,
    high_risk_logins=high_risk_logins,
    risk_dist=risk_dist,
    country_data=country_data,
    device_data=device_data,
    hour_data=hour_data,
    high_risk_data=high_risk_data,
    suspicious_data=suspicious_data
    )

@app.route('/api/data')
def api_data():
    """API endpoint for data"""
    df = load_data()
    if df is None:
        return jsonify({"error": "No data available"})
    
    return jsonify({
        "total_logins": len(df),
        "risk_distribution": df['risk_category'].value_counts().to_dict(),
        "country_distribution": df['country'].value_counts().head(10).to_dict(),
        "device_distribution": df['device_type'].value_counts().to_dict(),
        "risk_scores": df['risk_score'].tolist()
    })

if __name__ == '__main__':
    print("🚀 Starting Web Dashboard...")
    print("📊 Dashboard will be available at: http://localhost:5000")
    print("🌐 Opening browser...")
    
    import webbrowser
    import threading
    
    def open_browser():
        import time
        time.sleep(2)
        webbrowser.open('http://localhost:5000')
    
    threading.Thread(target=open_browser).start()
    
    app.run(debug=True, host='0.0.0.0', port=5000)
