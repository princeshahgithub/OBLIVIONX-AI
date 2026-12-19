import hmac
import os

def _secret(secrets, name):
    if secrets is None:
        return None
    try:
        value = secrets.get(name)
    except Exception:
        return None
    return value or None

def configured_credentials(secrets=None, environ=None):
    environ = os.environ if environ is None else environ
    username = environ.get('DASHBOARD_USERNAME') or _secret(secrets, 'dashboard_username')
    password = environ.get('DASHBOARD_PASSWORD') or _secret(secrets, 'dashboard_password')
    if username and password:
        return (str(username), str(password))
    return None

def demo_mode_enabled(secrets=None, environ=None):
    environ = os.environ if environ is None else environ
    value = environ.get('OBLIVIONX_DEMO_MODE') or _secret(secrets, 'oblivionx_demo_mode')
    return str(value).strip().lower() in ('1', 'true', 'yes')

def credentials_match(username, password, configured):
    if not configured:
        return False
    expected_user, expected_password = configured
    return hmac.compare_digest(str(username), expected_user) and hmac.compare_digest(str(password), expected_password)
