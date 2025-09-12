"""
Setup script for AI-Powered Anomalous Login Detection System
"""

import subprocess
import sys
import os

def install_requirements():
    """Install required packages"""
    print("📦 Installing required packages...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("✅ All packages installed successfully!")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Error installing packages: {e}")
        return False

def create_directories():
    """Create necessary directories"""
    directories = ['data', 'models', 'logs', 'outputs']
    
    for directory in directories:
        if not os.path.exists(directory):
            os.makedirs(directory)
            print(f"📁 Created directory: {directory}")

def run_initial_setup():
    """Run initial setup"""
    print("🔧 Running initial setup...")
    
    print("📊 Generating sample data...")
    try:
        from data_simulation import LoginDataSimulator
        
        simulator = LoginDataSimulator()
        df = simulator.generate_login_data(num_logins=1000, days_back=7)
        df = simulator.add_brute_force_attacks(df, num_attacks=20)
        df.to_csv('login_data.csv', index=False)
        
        print(f"✅ Generated {len(df)} sample login records")
    except Exception as e:
        print(f"❌ Error generating sample data: {e}")
        return False
    
    return True

def main():
    """Main setup function"""
    print("🚀 Setting up AI-Powered Anomalous Login Detection System")
    print("=" * 60)
    
    if not install_requirements():
        print("❌ Setup failed. Please install requirements manually.")
        return
    
    create_directories()
    
    if not run_initial_setup():
        print("❌ Initial setup failed.")
        return
    
    print("\n✅ Setup completed successfully!")
    print("\nNext steps:")
    print("1. Run demo: python main.py --mode demo")
    print("2. Launch dashboard: python main.py --mode dashboard")
    print("3. Run full pipeline: python main.py --mode full")
    print("\nFor help: python main.py --help")

if __name__ == "__main__":
    main()
