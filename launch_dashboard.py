"""
Dashboard Launcher
Simple script to launch the Streamlit dashboard
"""

import subprocess
import sys
import time
import webbrowser
import threading

def launch_dashboard():
    """Launch the Streamlit dashboard"""
    print("🚀 Launching Login Security Dashboard...")
    print("=" * 50)
    
    try:
        process = subprocess.Popen([
            sys.executable, "-m", "streamlit", "run", "dashboard.py",
            "--server.port", "8501",
            "--server.address", "localhost",
            "--browser.gatherUsageStats", "false"
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        
        print("⏳ Starting Streamlit server...")
        time.sleep(5)  # Wait for server to start
        
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        result = sock.connect_ex(('localhost', 8501))
        sock.close()
        
        if result == 0:
            print("✅ Dashboard is running!")
            print("🌐 Opening browser...")
            print("📊 Dashboard URL: http://localhost:8501")
            
            webbrowser.open('http://localhost:8501')
            
            print("\n🎉 Dashboard launched successfully!")
            print("Press Ctrl+C to stop the server")
            
            try:
                process.wait()
            except KeyboardInterrupt:
                print("\n🛑 Stopping dashboard...")
                process.terminate()
                print("✅ Dashboard stopped.")
        else:
            print("❌ Failed to start dashboard server")
            print("Error output:", process.stderr.read().decode())
            
    except Exception as e:
        print(f"❌ Error launching dashboard: {e}")

if __name__ == "__main__":
    launch_dashboard()
