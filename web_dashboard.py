import os
from flask import Flask, render_template_string, jsonify
import pandas as pd
import json
from datetime import datetime
import plotly.graph_objects as go
import plotly.utils
app = Flask(__name__)

def load_data():
    try:
        df = pd.read_csv('demo_results.csv')
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        return df
    except FileNotFoundError:
        return None

@app.route('/')
def dashboard():
    df = load_data()
    if df is None:
        return 'No data available. Please run the demo first.'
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
    return render_template_string('\n<!DOCTYPE html>\n<html>\n<head>\n <title>Login Security Dashboard</title>\n <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>\n <style>\n body { font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }\n .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px; }\n .stats { display: flex; gap: 20px; margin-bottom: 20px; }\n .stat-card { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); flex: 1; text-align: center; }\n .stat-number { font-size: 2em; font-weight: bold; color: #333; }\n .stat-label { color: #666; margin-top: 5px; }\n .charts { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }\n .chart { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }\n .table-container { background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }\n table { width: 100%; border-collapse: collapse; }\n th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }\n th { background-color: #f8f9fa; font-weight: bold; }\n .high-risk { color: #dc3545; font-weight: bold; }\n .suspicious { color: #ffc107; font-weight: bold; }\n .safe { color: #28a745; font-weight: bold; }\n </style>\n</head>\n<body>\n <div class="header">\n <h1> Login Security Dashboard</h1>\n <p>Synthetic login risk monitoring demo</p>\n </div>\n \n <div class="stats">\n <div class="stat-card">\n <div class="stat-number">{{ total_logins }}</div>\n <div class="stat-label">Total Logins</div>\n </div>\n <div class="stat-card">\n <div class="stat-number safe">{{ safe_logins }}</div>\n <div class="stat-label">Safe Logins</div>\n </div>\n <div class="stat-card">\n <div class="stat-number suspicious">{{ suspicious_logins }}</div>\n <div class="stat-label">Suspicious</div>\n </div>\n <div class="stat-card">\n <div class="stat-number high-risk">{{ high_risk_logins }}</div>\n <div class="stat-label">High Risk</div>\n </div>\n </div>\n \n <div class="charts">\n <div class="chart">\n <h3>Risk Level Distribution</h3>\n <div id="riskChart"></div>\n </div>\n <div class="chart">\n <h3>Login Activity by Hour</h3>\n <div id="hourChart"></div>\n </div>\n </div>\n \n <div class="charts">\n <div class="chart">\n <h3>Top Countries</h3>\n <div id="countryChart"></div>\n </div>\n <div class="chart">\n <h3>Device Types</h3>\n <div id="deviceChart"></div>\n </div>\n </div>\n \n <div class="table-container">\n <h3>High-Risk Login Attempts</h3>\n <table>\n <thead>\n <tr>\n <th>User ID</th>\n <th>Timestamp</th>\n <th>Country</th>\n <th>Risk Score</th>\n <th>Device</th>\n </tr>\n </thead>\n <tbody>\n {% for login in high_risk_data %}\n <tr>\n <td>{{ login.user_id }}</td>\n <td>{{ login.timestamp }}</td>\n <td>{{ login.country }}</td>\n <td class="high-risk">{{ "%.3f"|format(login.risk_score) }}</td>\n <td>{{ login.device_type }}</td>\n </tr>\n {% endfor %}\n </tbody>\n </table>\n </div>\n \n <div class="table-container">\n <h3>Suspicious Login Attempts</h3>\n <table>\n <thead>\n <tr>\n <th>User ID</th>\n <th>Timestamp</th>\n <th>Country</th>\n <th>Risk Score</th>\n <th>Device</th>\n </tr>\n </thead>\n <tbody>\n {% for login in suspicious_data[:10] %}\n <tr>\n <td>{{ login.user_id }}</td>\n <td>{{ login.timestamp }}</td>\n <td>{{ login.country }}</td>\n <td class="suspicious">{{ "%.3f"|format(login.risk_score) }}</td>\n <td>{{ login.device_type }}</td>\n </tr>\n {% endfor %}\n </tbody>\n </table>\n </div>\n\n <script>\n // Risk distribution pie chart\n var riskData = [{\n values: {{ risk_dist.values() | list }},\n labels: {{ risk_dist.keys() | list }},\n type: \'pie\',\n marker: {\n colors: [\'#28a745\', \'#ffc107\', \'#dc3545\']\n }\n }];\n \n var riskLayout = {\n height: 400,\n showlegend: true\n };\n \n Plotly.newPlot(\'riskChart\', riskData, riskLayout);\n \n // Hour activity bar chart\n var hourData = [{\n x: {{ hour_data.keys() | list }},\n y: {{ hour_data.values() | list }},\n type: \'bar\',\n marker: {color: \'#007bff\'}\n }];\n \n var hourLayout = {\n height: 400,\n xaxis: {title: \'Hour of Day\'},\n yaxis: {title: \'Number of Logins\'}\n };\n \n Plotly.newPlot(\'hourChart\', hourData, hourLayout);\n \n // Country bar chart\n var countryData = [{\n x: {{ country_data.keys() | list }},\n y: {{ country_data.values() | list }},\n type: \'bar\',\n marker: {color: \'#17a2b8\'}\n }];\n \n var countryLayout = {\n height: 400,\n xaxis: {title: \'Country\'},\n yaxis: {title: \'Number of Logins\'}\n };\n \n Plotly.newPlot(\'countryChart\', countryData, countryLayout);\n \n // Device bar chart\n var deviceData = [{\n x: {{ device_data.keys() | list }},\n y: {{ device_data.values() | list }},\n type: \'bar\',\n marker: {color: \'#6f42c1\'}\n }];\n \n var deviceLayout = {\n height: 400,\n xaxis: {title: \'Device Type\'},\n yaxis: {title: \'Number of Logins\'}\n };\n \n Plotly.newPlot(\'deviceChart\', deviceData, deviceLayout);\n </script>\n</body>\n</html>\n ', total_logins=total_logins, safe_logins=safe_logins, suspicious_logins=suspicious_logins, high_risk_logins=high_risk_logins, risk_dist=risk_dist, country_data=country_data, device_data=device_data, hour_data=hour_data, high_risk_data=high_risk_data, suspicious_data=suspicious_data)

@app.route('/api/data')
def api_data():
    df = load_data()
    if df is None:
        return jsonify({'error': 'No data available'})
    return jsonify({'total_logins': len(df), 'risk_distribution': df['risk_category'].value_counts().to_dict(), 'country_distribution': df['country'].value_counts().head(10).to_dict(), 'device_distribution': df['device_type'].value_counts().to_dict(), 'risk_scores': df['risk_score'].tolist()})
if __name__ == '__main__':
    print(' Starting Web Dashboard...')
    print(' Dashboard will be available at: http://localhost:5000')
    print(' Opening browser...')
    import webbrowser
    import threading

    def open_browser():
        import time
        time.sleep(2)
        webbrowser.open('http://localhost:5000')
    threading.Thread(target=open_browser).start()
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '5000'))
    app.run(debug=False, host=host, port=port)
