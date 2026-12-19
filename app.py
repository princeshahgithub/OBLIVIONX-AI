import os
import base64
import streamlit as st
from dashboard_auth import configured_credentials, credentials_match, demo_mode_enabled
_base_dir = os.path.dirname(__file__)
_logo_asset = os.path.join(_base_dir, 'assets', 'logo.png')
_logo_root = os.path.join(_base_dir, 'logo.png')
_PAGE_ICON = _logo_asset if os.path.exists(_logo_asset) else _logo_root if os.path.exists(_logo_root) else ''
st.set_page_config(page_title='Login Anomaly Detection', page_icon=_PAGE_ICON, layout='wide')
APP_NAME = 'Login Anomaly Detection'
DEFAULT_LOGO = 'https://via.placeholder.com/48x48.png?text=LA'

def get_logo_src() -> str:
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
    return DEFAULT_LOGO
LOGO_SRC = get_logo_src()
BRAND_PRIMARY = '#e5e7eb'
BRAND_BG = '#0b1220'
BRAND_CARD = '#121826'
BRAND_ACCENT = '#22d3ee'

def render_navbar() -> None:
    st.markdown(f'''\n <style>\n \n .navbar {{\n position: fixed;\n top: 0;\n left: 0;\n right: 0;\n z-index: 1000;\n background: {BRAND_BG};\n padding: 14px 20px;\n border-bottom: 1px solid #1f2937;\n display: flex;\n align-items: center;\n justify-content: space-between;\n }}\n \n .navbar-brand {{\n display: flex;\n align-items: center;\n gap: 12px;\n color: {BRAND_PRIMARY};\n text-decoration: none;\n font-size: 1.1rem;\n font-weight: 800;\n letter-spacing: .3px;\n }}\n \n .navbar-logo {{\n width: 36px;\n height: 36px;\n border-radius: 8px;\n border: 1px solid #1f2937;\n }}\n \n \n .stTextInput > div > div > input {{\n background: rgba(255,255,255,0.06);\n border: 1px solid #374151;\n border-radius: 8px;\n color: {BRAND_PRIMARY};\n padding: 12px 14px;\n font-size: 16px;\n transition: all .2s ease;\n }}\n .stTextInput > div > div > input:focus {{\n border-color: {BRAND_ACCENT};\n box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.15);\n background: rgba(255,255,255,0.08);\n }}\n .stTextInput label {{\n color: {BRAND_PRIMARY};\n font-weight: 600;\n margin-bottom: 8px;\n font-size: .9rem;\n }}\n \n .stButton > button {{\n background: linear-gradient(135deg, #0ea5e9 0%, #22d3ee 100%);\n color: white;\n border: none;\n border-radius: 8px;\n padding: 12px 20px;\n font-size: 16px;\n font-weight: 700;\n transition: all .2s ease;\n }}\n .stButton > button:hover {{\n transform: translateY(-1px);\n box-shadow: 0 6px 20px rgba(14,165,233,.35);\n }}\n .btn-secondary {{\n background: #6b7280 !important;\n }}\n .btn-secondary:hover {{\n box-shadow: 0 6px 20px rgba(107,114,128,.35) !important;\n }}\n \n \n #MainMenu {{visibility: hidden;}}\n footer {{visibility: hidden;}}\n header {{visibility: hidden;}}\n </style>\n <div class='navbar'>\n <div class='navbar-brand'>\n <img src="{LOGO_SRC}" alt="logo" class="navbar-logo"/>\n <span>{APP_NAME}</span>\n </div>\n <div></div>\n </div>\n ''', unsafe_allow_html=True)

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

def show_login():
    render_navbar()
    configured = get_configured_credentials()
    if configured is None and is_demo_mode():
        st.markdown("<div style='height:72px'></div>", unsafe_allow_html=True)
        st.warning('Demo mode: synthetic data only. Authentication is disabled by explicit OBLIVIONX_DEMO_MODE flag.')
        if st.button('Enter demo', use_container_width=True):
            st.session_state.is_authenticated = True
            st.rerun()
        return
    if configured is None:
        st.markdown("<div style='height:72px'></div>", unsafe_allow_html=True)
        st.error('Dashboard credentials are not configured. Set DASHBOARD_USERNAME and DASHBOARD_PASSWORD, or Streamlit secrets dashboard_username and dashboard_password. For local synthetic demo only, set OBLIVIONX_DEMO_MODE=1.')
        return
    st.markdown("<div style='height:72px'></div>", unsafe_allow_html=True)
    with st.form('login_form', clear_on_submit=False):
        u = st.text_input('Username', placeholder='Enter your username', value='')
        p = st.text_input('Password', type='password', placeholder='Enter your password')
        col1, col2 = st.columns([1, 1])
        with col1:
            ok = st.form_submit_button('Sign In', use_container_width=True)
        with col2:
            cancel = st.form_submit_button('Cancel', use_container_width=True)
    if 'ok' in locals() and ok:
        if credentials_match(u, p, configured):
            st.session_state.is_authenticated = True
            st.success('Welcome! Redirecting...')
            try:
                st.rerun()
            except Exception:
                pass
        else:
            st.error('Invalid credentials. Please try again.')

def main():
    if 'is_authenticated' not in st.session_state:
        st.session_state.is_authenticated = False
    if not st.session_state.is_authenticated:
        show_login()
        return
    import dashboard as dash
    dash.main()
if __name__ == '__main__':
    main()
