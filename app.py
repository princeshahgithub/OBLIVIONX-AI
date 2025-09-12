"""
Streamlit Multipage Entrypoint with Admin Login Gate
Run: python -m streamlit run app.py --server.port 8501 --server.headless false
"""

import os
import base64
import streamlit as st

# Resolve page icon to your logo if available
_base_dir = os.path.dirname(__file__)
_logo_asset = os.path.join(_base_dir, 'assets', 'logo.png')
_logo_root = os.path.join(_base_dir, 'logo.png')
_PAGE_ICON = _logo_asset if os.path.exists(_logo_asset) else (_logo_root if os.path.exists(_logo_root) else "")

# IMPORTANT: must be the first Streamlit call
st.set_page_config(page_title="Login Anomaly Detection", page_icon=_PAGE_ICON, layout="wide")

# -------- Branding Config --------
APP_NAME = "Login Anomaly Detection"
DEFAULT_LOGO = 'https://via.placeholder.com/48x48.png?text=LA'


def get_logo_src() -> str:
    """Return a logo source usable in <img src="...">.
    Precedence: env BRAND_LOGO_URL -> local assets/logo.png -> local ./logo.png -> placeholder URL.
    """
    # 1) Env URL
    env_url = os.environ.get('BRAND_LOGO_URL')
    if env_url:
        return env_url
    base_dir = os.path.dirname(__file__)
    # 2) Local assets/logo.png or ./logo.png
    for candidate in [os.path.join(base_dir, 'assets', 'logo.png'), os.path.join(base_dir, 'logo.png')]:
        if os.path.exists(candidate):
            try:
                with open(candidate, 'rb') as f:
                    b64 = base64.b64encode(f.read()).decode('utf-8')
                return f'data:image/png;base64,{b64}'
            except Exception:
                pass
    # 3) Placeholder
    return DEFAULT_LOGO


LOGO_SRC = get_logo_src()
BRAND_PRIMARY = "#e5e7eb"
BRAND_BG = "#0b1220"
BRAND_CARD = "#121826"
BRAND_ACCENT = "#22d3ee"


def render_navbar() -> None:
    st.markdown(
        f"""
        <style>
        /* Navigation Bar */
        .navbar {{
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            z-index: 1000;
            background: {BRAND_BG};
            padding: 14px 20px;
            border-bottom: 1px solid #1f2937;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }}
        
        .navbar-brand {{
            display: flex;
            align-items: center;
            gap: 12px;
            color: {BRAND_PRIMARY};
            text-decoration: none;
            font-size: 1.1rem;
            font-weight: 800;
            letter-spacing: .3px;
        }}
        
        .navbar-logo {{
            width: 36px;
            height: 36px;
            border-radius: 8px;
            border: 1px solid #1f2937;
        }}
        
        /* Inputs on dark */
        .stTextInput > div > div > input {{
            background: rgba(255,255,255,0.06);
            border: 1px solid #374151;
            border-radius: 8px;
            color: {BRAND_PRIMARY};
            padding: 12px 14px;
            font-size: 16px;
            transition: all .2s ease;
        }}
        .stTextInput > div > div > input:focus {{
            border-color: {BRAND_ACCENT};
            box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.15);
            background: rgba(255,255,255,0.08);
        }}
        .stTextInput label {{
            color: {BRAND_PRIMARY};
            font-weight: 600;
            margin-bottom: 8px;
            font-size: .9rem;
        }}
        
        .stButton > button {{
            background: linear-gradient(135deg, #0ea5e9 0%, #22d3ee 100%);
            color: white;
            border: none;
            border-radius: 8px;
            padding: 12px 20px;
            font-size: 16px;
            font-weight: 700;
            transition: all .2s ease;
        }}
        .stButton > button:hover {{
            transform: translateY(-1px);
            box-shadow: 0 6px 20px rgba(14,165,233,.35);
        }}
        .btn-secondary {{
            background: #6b7280 !important;
        }}
        .btn-secondary:hover {{
            box-shadow: 0 6px 20px rgba(107,114,128,.35) !important;
        }}
        
        /* Hide Streamlit default elements */
        #MainMenu {{visibility: hidden;}}
        footer {{visibility: hidden;}}
        header {{visibility: hidden;}}
        </style>
        <div class='navbar'>
            <div class='navbar-brand'>
                <img src="{LOGO_SRC}" alt="logo" class="navbar-logo"/>
                <span>{APP_NAME}</span>
            </div>
            <div></div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def get_demo_credentials():
    username = None
    password = None
    try:
        username = st.secrets.get('dashboard_username')
        password = st.secrets.get('dashboard_password')
    except Exception:
        pass
    return (username or 'admin', password or 'admin123')



def show_login():
    render_navbar()
    
    # Spacer so fields sit below fixed navbar
    st.markdown("<div style='height:72px'></div>", unsafe_allow_html=True)
    
    with st.form("login_form", clear_on_submit=False):
        u = st.text_input("Username", placeholder="Enter your username", value="admin")
        p = st.text_input("Password", type="password", placeholder="Enter your password")
        
        col1, col2 = st.columns([1, 1])
        with col1:
            ok = st.form_submit_button("Sign In", use_container_width=True)
        with col2:
            cancel = st.form_submit_button("Cancel", use_container_width=True)
    
    if 'ok' in locals() and ok:
        du, dp = get_demo_credentials()
        if u == du and p == dp:
            st.session_state.is_authenticated = True
            st.success("Welcome! Redirecting...")
            try:
                st.rerun()
            except Exception:
                pass
        else:
            st.error("Invalid credentials. Please try again.")



def main():
    if 'is_authenticated' not in st.session_state:
        st.session_state.is_authenticated = False

    if not st.session_state.is_authenticated:
        show_login()
        return

    import dashboard as dash
    dash.main()


if __name__ == "__main__":
    main()


