import os
import base64
import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import folium
from streamlit_folium import st_folium
from datetime import datetime, timedelta
import json
from feature_engineering import LoginFeatureEngineer
from anomaly_detection_model import LoginAnomalyDetector, RiskScorer
from dashboard_auth import configured_credentials, credentials_match, demo_mode_enabled
APP_NAME = 'Login Security Dashboard'
DEFAULT_LOGO = 'https://via.placeholder.com/40x40.png?text=LA'

def _get_logo_src() -> str:
    env_url = os.environ.get('BRAND_LOGO_URL')
    if env_url:
        return env_url
    base_dir = os.path.dirname(__file__)
    for candidate in [os.path.join(base_dir, 'assets', 'logo.png'), os.path.join(base_dir, 'logo.png')]:
        if os.path.exists(candidate):
            try:
                with open(candidate, 'rb') as f:
                    b64 = base64.b64encode(f.read()).decode('utf-8')
                return f'data:image/png;base64,{b64}'
            except Exception:
                pass
    try:
        return st.secrets.get('brand_logo_url', DEFAULT_LOGO)
    except Exception:
        return DEFAULT_LOGO
LOGO_URL = _get_logo_src()
BRAND_BG = '#0b1220'
BRAND_CARD = '#111827'
BRAND_ACCENT = '#22d3ee'

def render_brand_header() -> None:
    st.markdown(f'\n <style>\n .brand-top {{\n display:flex; align-items:center; gap:12px; padding:10px 0 8px 2px; margin-bottom:4px;\n }}\n h1, h2, h3 {{ color: #e5e7eb; }}\n </style>\n ', unsafe_allow_html=True)
    st.markdown(f'''\n <div class='brand-top'>\n <img src="{LOGO_URL}" width="44" height="44" style="border-radius:8px;border:1px solid #1f2937;"/>\n </div>\n ''', unsafe_allow_html=True)

def get_configured_credentials():
    try:
        secrets = st.secrets
    except Exception:
        secrets = None
    return configured_credentials(secrets)

def is_demo_mode():
    try:
        secrets = st.secrets
    except Exception:
        secrets = None
    return demo_mode_enabled(secrets)

def require_login() -> bool:
    if 'is_authenticated' not in st.session_state:
        st.session_state.is_authenticated = False
    if st.session_state.is_authenticated:
        return True
    configured = get_configured_credentials()
    if configured is None and is_demo_mode():
        st.warning('Demo mode: synthetic data only. Authentication is disabled by explicit OBLIVIONX_DEMO_MODE flag.')
        if st.button('Enter demo', use_container_width=True):
            st.session_state.is_authenticated = True
            st.rerun()
        return False
    if configured is None:
        st.error('Dashboard credentials are not configured. Set DASHBOARD_USERNAME and DASHBOARD_PASSWORD, or Streamlit secrets dashboard_username and dashboard_password. For local synthetic demo only, set OBLIVIONX_DEMO_MODE=1.')
        return False
    st.markdown("<h2 style='margin-bottom:0'> Secure Access</h2><span style='color:#888'>Login to view the dashboard</span>", unsafe_allow_html=True)
    with st.form('login_form', clear_on_submit=False):
        col_a, col_b = st.columns(2)
        with col_a:
            input_user = st.text_input('Username', value='', placeholder='Enter username')
        with col_b:
            input_pass = st.text_input('Password', value='', type='password', placeholder='Enter password')
        submitted = st.form_submit_button('Login', use_container_width=True)
    if submitted:
        if credentials_match(input_user, input_pass, configured):
            st.session_state.is_authenticated = True
            st.success('Login successful')
            try:
                st.rerun()
            except Exception:
                pass
        else:
            st.error('Invalid credentials')
    return False

def inject_global_css():
    st.markdown(f'\n <style>\n \n .main {{ padding-top: 0.5rem; }}\n [data-testid="stMetricValue"] {{ font-size: 2rem; font-weight: 700; }}\n \n .kpi-card {{ background: linear-gradient(180deg,{BRAND_CARD},{BRAND_BG}); border: 1px solid #1f2937; border-radius: 12px; padding: 16px; color: #e5e7eb; }}\n .section {{ background: {BRAND_BG}; border: 1px solid #1f2937; border-radius: 12px; padding: 16px; }}\n h1, h2, h3 {{ color: #e5e7eb; }}\n </style>\n ', unsafe_allow_html=True)

def _legend_left(fig):
    fig.update_layout(legend=dict(orientation='v', yanchor='top', y=1, xanchor='left', x=0, bgcolor='rgba(0,0,0,0)'))
    return fig

class LoginSecurityDashboard:

    def __init__(self):
        self.data = None
        inject_global_css()
        self.load_data()

    def _standardize_columns(self, df: pd.DataFrame) -> pd.DataFrame:
        col_aliases = {'user_id': ['user', 'userid', 'username', 'account_id'], 'timestamp': ['time', 'datetime', 'event_time', 'login_time'], 'ip_address': ['ip', 'src_ip', 'source_ip'], 'country': ['country_code', 'location_country', 'geo_country'], 'latitude': ['lat'], 'longitude': ['lon', 'lng', 'long'], 'device_id': ['device', 'device_hash', 'hwid'], 'device_type': ['device_type', 'platform'], 'browser': ['user_agent', 'browser_name'], 'os': ['os_name', 'operating_system'], 'login_result': ['result', 'status', 'outcome'], 'session_duration': ['duration', 'session_secs']}
        df_std = df.copy()
        lower_map = {c.lower(): c for c in df.columns}
        for target, aliases in col_aliases.items():
            if target in df_std.columns:
                continue
            found = None
            for name in [target] + aliases:
                if name in df_std.columns:
                    found = name
                    break
                if name in lower_map:
                    found = lower_map[name]
                    break
            if found:
                df_std[target] = df_std[found]
        required = ['user_id', 'timestamp', 'country', 'latitude', 'longitude', 'device_id', 'device_type', 'browser', 'os', 'login_result', 'session_duration']
        for col in required:
            if col not in df_std.columns:
                if col == 'session_duration':
                    df_std[col] = 0
                elif col == 'login_result':
                    df_std[col] = 'success'
                else:
                    df_std[col] = None
        df_std['timestamp'] = pd.to_datetime(df_std['timestamp'], errors='coerce')
        df_std = df_std.dropna(subset=['timestamp', 'user_id'])
        return df_std[required]

    @st.cache_data(show_spinner=False)
    def _train_and_score(_self, df_input: pd.DataFrame) -> pd.DataFrame:
        engineer = LoginFeatureEngineer()
        df_feat = engineer.engineer_all_features(df_input)
        detector = LoginAnomalyDetector(model_type='isolation_forest', contamination=0.1)
        detector.train(df_feat)
        scores = detector.predict_anomaly_scores(df_feat)
        risk = detector.make_risk_scorer()
        risk_scores = risk.calculate_risk_score(df_feat, scores)
        risk_categories = risk.categorize_risk(risk_scores)
        df_scored = df_feat.copy()
        df_scored['risk_score'] = risk_scores
        df_scored['risk_category'] = risk_categories
        return df_scored

    def load_data(self):
        with st.sidebar:
            st.image(LOGO_URL, width=64)
            st.subheader('Data Source')
            uploaded = st.file_uploader('Upload login CSV', type=['csv'])
            use_uploaded = st.checkbox('Use uploaded data', value=False)
        if uploaded and use_uploaded:
            try:
                raw = pd.read_csv(uploaded)
                std = self._standardize_columns(raw)
                if std.empty or std.isna().any().any():
                    raise ValueError('uploaded CSV is missing required login fields')
                self.data = self._train_and_score(std)
                st.sidebar.success('Uploaded data loaded and scored')
                return
            except Exception as e:
                st.sidebar.error(f'Failed to load uploaded CSV: {e}')
        try:
            self.data = pd.read_csv('login_data_with_predictions.csv')
            self.data['timestamp'] = pd.to_datetime(self.data['timestamp'])
        except FileNotFoundError:
            st.error('No data file found. Upload a CSV in the sidebar or run the training script.')
            self.data = pd.DataFrame()

    def create_risk_summary_cards(self):
        if self.data.empty:
            return
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            total_logins = len(self.data)
            st.markdown("<div class='kpi-card'><div>Total Logins</div>", unsafe_allow_html=True)
            st.metric(label='', value=total_logins)
            st.markdown('</div>', unsafe_allow_html=True)
        with col2:
            safe_logins = len(self.data[self.data['risk_category'] == 'Safe'])
            st.markdown("<div class='kpi-card'><div>Safe</div>", unsafe_allow_html=True)
            st.metric(label='', value=safe_logins, delta=f'{safe_logins / total_logins * 100:.1f}%')
            st.markdown('</div>', unsafe_allow_html=True)
        with col3:
            suspicious_logins = len(self.data[self.data['risk_category'] == 'Suspicious'])
            st.markdown("<div class='kpi-card'><div>Suspicious</div>", unsafe_allow_html=True)
            st.metric(label='', value=suspicious_logins, delta=f'{suspicious_logins / total_logins * 100:.1f}%')
            st.markdown('</div>', unsafe_allow_html=True)
        with col4:
            high_risk_logins = len(self.data[self.data['risk_category'] == 'High Risk'])
            st.markdown("<div class='kpi-card'><div>High Risk</div>", unsafe_allow_html=True)
            st.metric(label='', value=high_risk_logins, delta=f'{high_risk_logins / total_logins * 100:.1f}%')
            st.markdown('</div>', unsafe_allow_html=True)

    def create_risk_distribution_chart(self):
        if self.data.empty:
            return
        risk_counts = self.data['risk_category'].value_counts()
        fig = px.pie(values=risk_counts.values, names=risk_counts.index, title='Risk Level Distribution', color_discrete_map={'Safe': '#2E8B57', 'Suspicious': '#FFA500', 'High Risk': '#DC143C'})
        fig.update_traces(textposition='inside', textinfo='percent+label')
        _legend_left(fig)
        st.plotly_chart(fig, use_container_width=True)

    def create_timeline_chart(self):
        if self.data.empty:
            return
        timeline_data = self.data.groupby([self.data['timestamp'].dt.floor('H'), 'risk_category']).size().reset_index(name='count')
        timeline_data.columns = ['hour', 'risk_category', 'count']
        fig = px.line(timeline_data, x='hour', y='count', color='risk_category', title='Login Activity Timeline by Risk Level', color_discrete_map={'Safe': '#2E8B57', 'Suspicious': '#FFA500', 'High Risk': '#DC143C'})
        fig.update_layout(xaxis_title='Time', yaxis_title='Number of Logins', hovermode='x unified')
        _legend_left(fig)
        st.plotly_chart(fig, use_container_width=True)

    def create_geographic_map(self):
        if self.data.empty:
            return
        df_valid = self.data.dropna(subset=['latitude', 'longitude'])
        if df_valid.empty:
            st.info('Map not available: no valid latitude/longitude values in data.')
            return
        avg_lat = df_valid['latitude'].mean()
        avg_lon = df_valid['longitude'].mean()
        m = folium.Map(location=[avg_lat, avg_lon], zoom_start=2, tiles='OpenStreetMap')
        for idx, row in df_valid.iterrows():
            color = {'Safe': 'green', 'Suspicious': 'orange', 'High Risk': 'red'}.get(row['risk_category'], 'blue')
            folium.CircleMarker(location=[row['latitude'], row['longitude']], radius=5, popup=f'\n User: {row["user_id"]}<br>\n Risk: {row["risk_category"]}<br>\n Score: {row["risk_score"]:.3f}<br>\n Country: {row["country"]}<br>\n Time: {row["timestamp"]}\n ', color=color, fill=True, fillOpacity=0.7).add_to(m)
        st_folium(m, width=700, height=500)

    def create_risk_score_distribution(self):
        if self.data.empty:
            return
        fig = px.histogram(self.data, x='risk_score', color='risk_category', title='Risk Score Distribution', nbins=30, color_discrete_map={'Safe': '#2E8B57', 'Suspicious': '#FFA500', 'High Risk': '#DC143C'})
        fig.update_layout(xaxis_title='Risk Score', yaxis_title='Frequency', barmode='overlay')
        _legend_left(fig)
        st.plotly_chart(fig, use_container_width=True)

    def create_device_analysis(self):
        if self.data.empty:
            return
        col1, col2 = st.columns(2)
        with col1:
            device_counts = self.data['device_type'].value_counts()
            fig = px.pie(values=device_counts.values, names=device_counts.index, title='Device Type Distribution')
            _legend_left(fig)
            st.plotly_chart(fig, use_container_width=True)
        with col2:
            device_risk = self.data.groupby(['device_type', 'risk_category']).size().reset_index(name='count')
            fig = px.bar(device_risk, x='device_type', y='count', color='risk_category', title='Risk Level by Device Type', color_discrete_map={'Safe': '#2E8B57', 'Suspicious': '#FFA500', 'High Risk': '#DC143C'})
            _legend_left(fig)
            st.plotly_chart(fig, use_container_width=True)

    def create_high_risk_table(self):
        if self.data.empty:
            return
        high_risk_data = self.data[self.data['risk_category'] == 'High Risk'].copy()
        if len(high_risk_data) == 0:
            st.info('No high-risk logins found.')
            return
        high_risk_data = high_risk_data.sort_values('risk_score', ascending=False)
        display_columns = ['user_id', 'timestamp', 'country', 'ip_address', 'device_type', 'risk_score', 'risk_category']
        st.subheader('High-Risk Login Attempts')
        st.dataframe(high_risk_data[display_columns], use_container_width=True, hide_index=True)

    def create_user_analysis(self):
        if self.data.empty:
            return
        st.subheader('User Analysis')
        users = self.data['user_id'].unique()
        selected_user = st.selectbox('Select User', users)
        if selected_user:
            user_data = self.data[self.data['user_id'] == selected_user]
            col1, col2 = st.columns(2)
            with col1:
                risk_counts = user_data['risk_category'].value_counts()
                fig = px.pie(values=risk_counts.values, names=risk_counts.index, title=f'Risk Distribution for {selected_user}', color_discrete_map={'Safe': '#2E8B57', 'Suspicious': '#FFA500', 'High Risk': '#DC143C'})
                _legend_left(fig)
                st.plotly_chart(fig, use_container_width=True)
            with col2:
                user_data_sorted = user_data.sort_values('timestamp')
                fig = px.scatter(user_data_sorted, x='timestamp', y='risk_score', color='risk_category', title=f'Risk Score Timeline for {selected_user}', color_discrete_map={'Safe': '#2E8B57', 'Suspicious': '#FFA500', 'High Risk': '#DC143C'})
                _legend_left(fig)
                st.plotly_chart(fig, use_container_width=True)

    def create_feature_importance_chart(self):
        if self.data.empty:
            return
        features = ['geo_anomaly_score', 'device_novelty_score', 'brute_force_score', 'failed_attempts_30min', 'is_odd_hour', 'frequency_anomaly_score']
        importance_scores = []
        for feature in features:
            if feature in self.data.columns:
                corr = abs(self.data[feature].corr(self.data['risk_score']))
                importance_scores.append(corr)
            else:
                importance_scores.append(0)
        fig = px.bar(x=features, y=importance_scores, title='Feature Importance (Correlation with Risk Score)', labels={'x': 'Features', 'y': 'Importance Score'})
        fig.update_layout(xaxis_tickangle=-45)
        _legend_left(fig)
        st.plotly_chart(fig, use_container_width=True)

    def run_dashboard(self):
        if not require_login():
            return
        if self.data.empty:
            st.error('No data available. Please run the data generation and analysis scripts first.')
            return
        st.sidebar.header('Filters')
        min_date = self.data['timestamp'].min().date()
        max_date = self.data['timestamp'].max().date()
        date_range = st.sidebar.date_input('Date Range', value=(min_date, max_date), min_value=min_date, max_value=max_date)
        if isinstance(date_range, tuple) and len(date_range) == 2:
            start_date, end_date = date_range
        else:
            start_date = date_range if not isinstance(date_range, tuple) else min_date
            end_date = start_date
        risk_levels = st.sidebar.multiselect('Risk Levels', options=['Safe', 'Suspicious', 'High Risk'], default=['Safe', 'Suspicious', 'High Risk'])
        filtered_data = self.data[(self.data['timestamp'].dt.date >= start_date) & (self.data['timestamp'].dt.date <= end_date) & self.data['risk_category'].isin(risk_levels)]
        original_data = self.data
        self.data = filtered_data
        with st.container():
            colA, colB, colC, colD = st.columns(4)
            with colA:
                st.markdown("<div class='kpi-card'><div>Total Logins</div>", unsafe_allow_html=True)
                total_logins = len(self.data)
                st.metric(label='', value=total_logins)
                st.markdown('</div>', unsafe_allow_html=True)
            with colB:
                safe_logins = len(self.data[self.data['risk_category'] == 'Safe'])
                st.markdown("<div class='kpi-card'><div>Safe</div>", unsafe_allow_html=True)
                st.metric(label='', value=safe_logins, delta=f'{safe_logins / total_logins * 100:.1f}%')
                st.markdown('</div>', unsafe_allow_html=True)
            with colC:
                suspicious_logins = len(self.data[self.data['risk_category'] == 'Suspicious'])
                st.markdown("<div class='kpi-card'><div>Suspicious</div>", unsafe_allow_html=True)
                st.metric(label='', value=suspicious_logins, delta=f'{suspicious_logins / total_logins * 100:.1f}%')
                st.markdown('</div>', unsafe_allow_html=True)
            with colD:
                high_risk_logins = len(self.data[self.data['risk_category'] == 'High Risk'])
                st.markdown("<div class='kpi-card'><div>High Risk</div>", unsafe_allow_html=True)
                st.metric(label='', value=high_risk_logins, delta=f'{high_risk_logins / total_logins * 100:.1f}%')
                st.markdown('</div>', unsafe_allow_html=True)
        st.markdown('---')
        col1, col2 = st.columns(2)
        with col1:
            self.create_risk_distribution_chart()
        with col2:
            self.create_risk_score_distribution()
        st.markdown('---')
        self.create_timeline_chart()
        st.markdown('---')
        col1, col2 = st.columns(2)
        with col1:
            self.create_geographic_map()
        with col2:
            self.create_device_analysis()
        st.markdown('---')
        self.create_high_risk_table()
        st.markdown('---')
        self.create_user_analysis()
        st.markdown('---')
        self.create_feature_importance_chart()
        self.data = original_data

def main():
    dashboard = LoginSecurityDashboard()
    dashboard.run_dashboard()
if __name__ == '__main__':
    main()
