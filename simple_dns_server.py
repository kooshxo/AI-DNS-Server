#!/usr/bin/env python3
"""
Simplified AI DNS Server - Basic version without heavy ML dependencies
"""
import socket
import threading
import time
import logging
import yaml
import os
from typing import Optional, Dict, Any, Set
import requests
from urllib.parse import urlparse


class SimpleDNSResolver:
    """Simplified DNS resolver with basic blocking capabilities"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.logger = self._setup_logging()
        self.cache = {}
        self.cache_ttl = config.get('features', {}).get('cache_ttl', 300)
        self.upstream_dns = config.get('server', {}).get('upstream_dns', '8.8.8.8')
        self.block_ip = config.get('server', {}).get('block_ip', '0.0.0.0')
        
        # Load domain lists
        self.whitelist = self._load_domain_list('whitelist')
        self.blacklist = self._load_domain_list('blacklist')
        self.ad_domains = self._load_domain_list('ad_domains')
        
        self.logger.info("Simple DNS Resolver initialized successfully")
        self.logger.info(f"Loaded {len(self.whitelist)} whitelist domains")
        self.logger.info(f"Loaded {len(self.blacklist)} blacklist domains")
        self.logger.info(f"Loaded {len(self.ad_domains)} ad domains")
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration"""
        log_config = self.config.get('logging', {})
        level = getattr(logging, log_config.get('level', 'INFO'))
        
        logger = logging.getLogger('simple_dns')
        logger.setLevel(level)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(level)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
        # File handler
        if log_config.get('file'):
            os.makedirs(os.path.dirname(log_config['file']), exist_ok=True)
            file_handler = logging.FileHandler(log_config['file'])
            file_handler.setLevel(level)
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        
        return logger
    
    def _load_domain_list(self, list_type: str) -> Set[str]:
        """Load domain lists from files"""
        list_files = {
            'whitelist': self.config.get('domains', {}).get('whitelist_file', 'data/whitelist.txt'),
            'blacklist': self.config.get('domains', {}).get('blacklist_file', 'data/blacklist.txt'),
            'ad_domains': self.config.get('domains', {}).get('ad_domains_file', 'data/ad_domains.txt')
        }
        
        file_path = list_files.get(list_type)
        domains = set()
        
        try:
            if file_path and os.path.exists(file_path):
                with open(file_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        domain = line.strip().lower()
                        if domain and not domain.startswith('#'):
                            domain = self._clean_domain(domain)
                            if domain:
                                domains.add(domain)
                self.logger.info(f"Loaded {len(domains)} domains from {list_type}")
            else:
                self.logger.warning(f"Domain list file not found: {file_path}")
        except Exception as e:
            self.logger.error(f"Error loading {list_type}: {e}")
        
        return domains
    
    def _clean_domain(self, domain: str) -> str:
        """Clean and normalize domain name"""
        # Remove protocol
        if '://' in domain:
            domain = domain.split('://', 1)[1]
        
        # Remove path and query parameters
        domain = domain.split('/')[0].split('?')[0].split('#')[0]
        
        # Remove port
        if ':' in domain:
            domain = domain.split(':')[0]
        
        # Remove www prefix
        if domain.startswith('www.'):
            domain = domain[4:]
        
        # Remove trailing dot
        domain = domain.rstrip('.')
        
        return domain.lower()
    
    def _is_domain_blocked(self, domain: str) -> tuple[bool, str]:
        """
        Check if domain should be blocked
        Returns (is_blocked, reason)
        """
        domain = domain.lower().rstrip('.')
        
        # Check whitelist first
        if domain in self.whitelist:
            return False, "whitelisted"
        
        # Check blacklist
        if domain in self.blacklist:
            return True, "blacklisted"
        
        # Check ad domains
        if self.config.get('features', {}).get('block_ads', True):
            if domain in self.ad_domains:
                return True, "ad_domain"
        
        # Rule-based heuristics
        if self._is_suspicious_domain(domain):
            return True, "suspicious_pattern"
        
        return False, "clean"
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Rule-based suspicious domain detection"""
        # Check for suspicious patterns
        suspicious_indicators = [
            # Very long domains
            len(domain) > 50,
            # Too many hyphens
            domain.count('-') > 3,
            # Too many subdomains
            domain.count('.') > 4,
            # Common phishing patterns
            any(pattern in domain for pattern in [
                'secure-', 'account-', 'login-', 'verify-',
                'update-', 'confirm-', 'bank-', 'paypal-',
                'amazon-', 'google-', 'microsoft-', 'apple-'
            ]),
            # Suspicious TLDs
            domain.endswith(('.tk', '.ml', '.ga', '.cf')),
            # Mixed numbers and letters in suspicious patterns
            any(char.isdigit() and any(c.isalpha() for c in domain[i:i+5]) 
                for i, char in enumerate(domain) if char.isdigit())
        ]
        
        return any(suspicious_indicators)
    
    def _query_upstream_dns(self, domain: str) -> Optional[str]:
        """Query upstream DNS server for A record"""
        try:
            import socket
            result = socket.gethostbyname(domain)
            return result
        except socket.gaierror:
            return None
    
    def resolve_domain(self, domain: str) -> tuple[str, str]:
        """
        Resolve domain to IP address
        Returns (ip_address, reason)
        """
        domain = self._clean_domain(domain)
        
        # Log query if enabled
        if self.config.get('features', {}).get('log_queries', True):
            self.logger.info(f"DNS Query: {domain}")
        
        # Check if domain should be blocked
        is_blocked, reason = self._is_domain_blocked(domain)
        
        if is_blocked:
            self.logger.warning(f"Blocking {domain} - Reason: {reason}")
            return self.block_ip, reason
        
        # Query upstream DNS for clean domains
        ip = self._query_upstream_dns(domain)
        if ip:
            self.logger.debug(f"Resolved {domain} to {ip}")
            return ip, "resolved"
        
        # If upstream fails, return block IP
        self.logger.warning(f"Failed to resolve {domain}, blocking")
        return self.block_ip, "resolution_failed"


class SimpleDNSServer:
    """Simple DNS server implementation"""
    
    def __init__(self, config_file: str = "config.yaml"):
        self.config = self._load_config(config_file)
        self.resolver = SimpleDNSResolver(self.config)
        self.logger = self.resolver.logger
        self.running = False
    
    def _load_config(self, config_file: str) -> Dict[str, Any]:
        """Load configuration from YAML file"""
        try:
            with open(config_file, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"Error loading config: {e}")
            return {}
    
    def start(self):
        """Start the DNS server"""
        server_config = self.config.get('server', {})
        host = server_config.get('host', '127.0.0.1')
        port = server_config.get('port', 53)
        
        try:
            self.logger.info(f"Starting Simple DNS Server on {host}:{port}")
            self.logger.info("Server started successfully. Press Ctrl+C to stop.")
            
            # Create UDP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((host, port))
            self.running = True
            
            while self.running:
                try:
                    data, addr = sock.recvfrom(1024)
                    # Simple DNS response - just return block IP for now
                    # In a real implementation, you'd parse the DNS packet
                    response = self._create_dns_response(data, addr)
                    if response:
                        sock.sendto(response, addr)
                except socket.error as e:
                    if self.running:
                        self.logger.error(f"Socket error: {e}")
                except KeyboardInterrupt:
                    break
            
            sock.close()
            self.logger.info("DNS server stopped")
            
        except PermissionError:
            self.logger.error("Permission denied. Try running as administrator/sudo")
        except Exception as e:
            self.logger.error(f"Failed to start DNS server: {e}")
            raise
    
    def _create_dns_response(self, data: bytes, addr: tuple) -> Optional[bytes]:
        """Create a simple DNS response"""
        try:
            # This is a simplified response - in reality you'd parse the DNS packet
            # For now, just return a basic response
            return b'\x00\x00\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01'
        except Exception as e:
            self.logger.error(f"Error creating DNS response: {e}")
            return None
    
    def stop(self):
        """Stop the DNS server"""
        self.running = False


def create_initial_domain_lists():
    """Create initial domain lists"""
    os.makedirs('data', exist_ok=True)
    
    # Create whitelist
    whitelist_domains = [
        'google.com', 'googleapis.com', 'gstatic.com',
        'facebook.com', 'fbcdn.net',
        'amazon.com', 'amazonaws.com',
        'microsoft.com', 'microsoftonline.com',
        'apple.com', 'icloud.com',
        'github.com', 'githubusercontent.com',
        'stackoverflow.com', 'stackexchange.com',
        'reddit.com', 'redditstatic.com',
        'wikipedia.org', 'wikimedia.org',
        'youtube.com', 'ytimg.com',
        'twitter.com', 'twimg.com',
        'linkedin.com', 'licdn.com',
        'instagram.com', 'cdninstagram.com',
        'netflix.com', 'nflximg.net',
        'spotify.com', 'scdn.co',
        'dropbox.com', 'dropboxapi.com',
        'slack.com', 'slack-edge.com',
        'zoom.us', 'zoomgov.com',
        'adobe.com', 'adobelogin.com',
        'salesforce.com', 'force.com'
    ]
    
    with open('data/whitelist.txt', 'w') as f:
        f.write("# Whitelist domains - always allowed\n")
        for domain in whitelist_domains:
            f.write(f"{domain}\n")
    
    # Create blacklist
    blacklist_domains = [
        'malware.com', 'phishing.net', 'scam.org',
        'secure-paypal-verification.com',
        'amazon-account-update.net',
        'google-security-alert.org',
        'microsoft-support-center.info',
        'apple-id-verification.co.uk',
        'bank-of-america-secure.com',
        'facebook-login-verify.net',
        'twitter-account-suspended.org',
        'instagram-security-alert.info',
        'linkedin-verification-required.com'
    ]
    
    with open('data/blacklist.txt', 'w') as f:
        f.write("# Blacklist domains - always blocked\n")
        for domain in blacklist_domains:
            f.write(f"{domain}\n")
    
    # Create ad domains
    ad_domains = [
        'doubleclick.net', 'googlesyndication.com',
        'googleadservices.com', 'amazon-adsystem.com',
        'ads.yahoo.com', 'adsystem.amazon.com',
        'googletagmanager.com', 'googletagservices.com',
        'google-analytics.com', 'facebook.com/tr',
        'connect.facebook.net', 'scorecardresearch.com',
        'quantserve.com', 'outbrain.com', 'taboola.com'
    ]
    
    with open('data/ad_domains.txt', 'w') as f:
        f.write("# Ad domains - blocked when ad blocking is enabled\n")
        for domain in ad_domains:
            f.write(f"{domain}\n")
    
    print("Created initial domain lists in data/ directory")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Simple AI DNS Server")
    parser.add_argument("--config", default="config.yaml", help="Configuration file path")
    parser.add_argument("--host", help="Server host (overrides config)")
    parser.add_argument("--port", type=int, help="Server port (overrides config)")
    parser.add_argument("--setup", action="store_true", help="Setup initial domain lists")
    
    args = parser.parse_args()
    
    if args.setup:
        create_initial_domain_lists()
        return 0
    
    # Create and start server
    server = SimpleDNSServer(args.config)
    
    # Override config with command line arguments
    if args.host:
        server.config['server']['host'] = args.host
    if args.port:
        server.config['server']['port'] = args.port
    
    try:
        server.start()
    except Exception as e:
        print(f"Server error: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())
