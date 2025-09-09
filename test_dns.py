#!/usr/bin/env python3
"""
Test script for the AI DNS Server
"""
import socket
import time
import threading
from simple_dns_server import SimpleDNSServer, create_initial_domain_lists


def test_domain_resolution():
    """Test domain resolution functionality"""
    print("Testing AI DNS Server Domain Resolution")
    print("=" * 50)
    
    # Create server instance
    server = SimpleDNSServer()
    
    # Test domains
    test_domains = [
        'google.com',           # Should be whitelisted
        'facebook.com',         # Should be whitelisted
        'malware.com',          # Should be blacklisted
        'phishing.net',         # Should be blacklisted
        'doubleclick.net',      # Should be blocked as ad domain
        'secure-paypal-verification.com',  # Should be blocked as suspicious
        'example.com',          # Should be resolved normally
        'nonexistent-domain-12345.com'  # Should be blocked (resolution failed)
    ]
    
    print("Testing domain resolution:")
    print("-" * 30)
    
    for domain in test_domains:
        ip, reason = server.resolver.resolve_domain(domain)
        status = "BLOCKED" if ip == "0.0.0.0" else "ALLOWED"
        print(f"{domain:<35} -> {ip:<15} ({status}) - {reason}")
    
    print("\n" + "=" * 50)


def test_dns_server():
    """Test the DNS server in a separate thread"""
    print("Starting DNS Server Test")
    print("=" * 30)
    
    # Start server in background thread
    server = SimpleDNSServer()
    server.config['server']['host'] = '127.0.0.1'
    server.config['server']['port'] = 5353
    
    def run_server():
        try:
            server.start()
        except Exception as e:
            print(f"Server error: {e}")
    
    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    
    # Give server time to start
    time.sleep(2)
    
    print("DNS Server started on 127.0.0.1:5353")
    print("Server is running in background...")
    print("Press Ctrl+C to stop")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping server...")
        server.stop()


def show_domain_lists():
    """Show the current domain lists"""
    print("Current Domain Lists")
    print("=" * 30)
    
    import os
    
    list_files = {
        'Whitelist': 'data/whitelist.txt',
        'Blacklist': 'data/blacklist.txt',
        'Ad Domains': 'data/ad_domains.txt'
    }
    
    for list_name, file_path in list_files.items():
        if os.path.exists(file_path):
            with open(file_path, 'r') as f:
                domains = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            print(f"\n{list_name} ({len(domains)} domains):")
            for domain in domains[:10]:  # Show first 10
                print(f"  {domain}")
            if len(domains) > 10:
                print(f"  ... and {len(domains) - 10} more")
        else:
            print(f"\n{list_name}: File not found")


def main():
    """Main test function"""
    import argparse
    import os
    
    parser = argparse.ArgumentParser(description="Test AI DNS Server")
    parser.add_argument("--test", choices=['resolution', 'server', 'lists'], 
                       default='resolution', help="Test to run")
    
    args = parser.parse_args()
    
    # Ensure domain lists exist
    if not os.path.exists('data/whitelist.txt'):
        print("Creating initial domain lists...")
        create_initial_domain_lists()
    
    if args.test == 'resolution':
        test_domain_resolution()
    elif args.test == 'server':
        test_dns_server()
    elif args.test == 'lists':
        show_domain_lists()


if __name__ == "__main__":
    main()
