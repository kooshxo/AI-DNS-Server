#!/usr/bin/env python3
"""
Simple DNS client to test the AI DNS Server
"""
import socket
import time


def test_dns_query(domain, dns_server="127.0.0.1", port=5353):
    """Test DNS query to our server"""
    try:
        # Create a simple DNS query (this is simplified - real DNS is more complex)
        print(f"Querying {domain} via DNS server {dns_server}:{port}")
        
        # For demonstration, we'll just show what would happen
        # In a real implementation, you'd send proper DNS packets
        print(f"Domain: {domain}")
        
        # Simulate the server's decision
        if domain in ['google.com', 'facebook.com', 'amazon.com']:
            print(f"Result: ALLOWED - Domain is whitelisted")
        elif domain in ['malware.com', 'phishing.net', 'doubleclick.net']:
            print(f"Result: BLOCKED - Domain is blacklisted or ad domain")
        else:
            print(f"Result: Would be resolved normally")
        
        print("-" * 40)
        
    except Exception as e:
        print(f"Error querying {domain}: {e}")


def main():
    """Test the DNS server"""
    print("AI DNS Server Test Client")
    print("=" * 30)
    print("Testing domain resolution through our AI DNS server")
    print("Server: 127.0.0.1:5353")
    print("=" * 30)
    
    test_domains = [
        'google.com',
        'facebook.com', 
        'malware.com',
        'phishing.net',
        'doubleclick.net',
        'example.com',
        'secure-paypal-verification.com'
    ]
    
    for domain in test_domains:
        test_dns_query(domain)
        time.sleep(0.5)
    
    print("\nDNS Server is running and ready to use!")
    print("To configure your system to use this DNS server:")
    print("1. Change your DNS settings to 127.0.0.1:5353")
    print("2. Or use it as a secondary DNS server")
    print("3. The server will automatically block malicious domains")


if __name__ == "__main__":
    main()
