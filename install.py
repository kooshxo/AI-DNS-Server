#!/usr/bin/env python3
"""
Installation script for AI DNS Server
"""
import os
import sys
import subprocess
import platform
import shutil
from pathlib import Path


def run_command(command, description):
    """Run a command and handle errors"""
    print(f"Running: {description}")
    try:
        result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
        print(f"✓ {description} completed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"✗ {description} failed: {e}")
        if e.stdout:
            print(f"stdout: {e.stdout}")
        if e.stderr:
            print(f"stderr: {e.stderr}")
        return False


def check_python_version():
    """Check if Python version is compatible"""
    version = sys.version_info
    if version.major < 3 or (version.major == 3 and version.minor < 8):
        print("✗ Python 3.8 or higher is required")
        print(f"Current version: {version.major}.{version.minor}.{version.micro}")
        return False
    
    print(f"✓ Python {version.major}.{version.minor}.{version.micro} is compatible")
    return True


def install_dependencies():
    """Install Python dependencies"""
    print("\nInstalling Python dependencies...")
    
    # Upgrade pip first
    if not run_command(f"{sys.executable} -m pip install --upgrade pip", "Upgrading pip"):
        return False
    
    # Install requirements
    if not run_command(f"{sys.executable} -m pip install -r requirements.txt", "Installing requirements"):
        return False
    
    return True


def create_directories():
    """Create necessary directories"""
    print("\nCreating directories...")
    
    directories = ['data', 'models', 'logs']
    
    for directory in directories:
        try:
            os.makedirs(directory, exist_ok=True)
            print(f"✓ Created directory: {directory}")
        except Exception as e:
            print(f"✗ Failed to create directory {directory}: {e}")
            return False
    
    return True


def setup_initial_data():
    """Setup initial domain lists and train model"""
    print("\nSetting up initial data...")
    
    # Run setup command
    if not run_command(f"{sys.executable} main.py setup", "Initial setup"):
        print("Warning: Initial setup failed, but you can run it manually later")
        return True
    
    return True


def create_systemd_service():
    """Create systemd service file for Linux"""
    if platform.system() != "Linux":
        return True
    
    print("\nCreating systemd service...")
    
    service_content = f"""[Unit]
Description=AI DNS Server
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory={os.getcwd()}
ExecStart={sys.executable} {os.path.join(os.getcwd(), 'main.py')} server
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
"""
    
    try:
        service_file = "/etc/systemd/system/ai-dns-server.service"
        with open(service_file, 'w') as f:
            f.write(service_content)
        
        print(f"✓ Created systemd service: {service_file}")
        print("To enable the service, run:")
        print("  sudo systemctl enable ai-dns-server")
        print("  sudo systemctl start ai-dns-server")
        
    except PermissionError:
        print("✗ Permission denied creating systemd service")
        print("You can create it manually later")
    except Exception as e:
        print(f"✗ Failed to create systemd service: {e}")
    
    return True


def create_windows_service():
    """Create Windows service configuration"""
    if platform.system() != "Windows":
        return True
    
    print("\nWindows service configuration:")
    print("To run as a Windows service, you can use tools like:")
    print("- NSSM (Non-Sucking Service Manager)")
    print("- pywin32 service wrapper")
    print("- Task Scheduler")
    
    return True


def show_usage_instructions():
    """Show usage instructions"""
    print("\n" + "="*60)
    print("AI DNS Server Installation Complete!")
    print("="*60)
    
    print("\nUsage Instructions:")
    print("1. Start the server:")
    print("   python main.py server")
    
    print("\n2. Configure your system to use this DNS server:")
    print("   - Windows: Change DNS settings to 127.0.0.1")
    print("   - Linux: Edit /etc/resolv.conf or use NetworkManager")
    print("   - macOS: Change DNS in System Preferences")
    
    print("\n3. Manage domain lists:")
    print("   python main.py domain add example.com blacklist")
    print("   python main.py domain list blacklist")
    print("   python main.py domain update phishing")
    
    print("\n4. Train/retrain the AI model:")
    print("   python main.py train")
    
    print("\n5. View logs:")
    print("   tail -f logs/dns_server.log")
    
    print("\nConfiguration file: config.yaml")
    print("Domain lists: data/ directory")
    print("AI models: models/ directory")
    
    print("\nFor more help:")
    print("   python main.py --help")


def main():
    """Main installation function"""
    print("AI DNS Server Installation")
    print("=" * 40)
    
    # Check Python version
    if not check_python_version():
        return 1
    
    # Install dependencies
    if not install_dependencies():
        print("✗ Installation failed at dependency installation")
        return 1
    
    # Create directories
    if not create_directories():
        print("✗ Installation failed at directory creation")
        return 1
    
    # Setup initial data
    if not setup_initial_data():
        print("✗ Installation failed at initial data setup")
        return 1
    
    # Create service files
    create_systemd_service()
    create_windows_service()
    
    # Show usage instructions
    show_usage_instructions()
    
    print("\n✓ Installation completed successfully!")
    return 0


if __name__ == "__main__":
    exit(main())
