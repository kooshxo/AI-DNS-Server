"""
AI-Powered DNS Server for blocking phishing and ads
"""
import socket
import threading
import time
import logging
from typing import Optional, Dict, Any
import yaml
from dnslib import DNSRecord, DNSHeader, RR, QTYPE, A, NS, SOA
from dnslib.server import DNSServer, BaseResolver
import requests
import tldextract
from urllib.parse import urlparse
import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
import os
import json
from datetime import datetime, timedelta


class AIDNSResolver(BaseResolver):
    """AI-powered DNS resolver that blocks malicious domains"""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.logger = self._setup_logging()
        self.cache = {}
        self.cache_ttl = config.get('features', {}).get('cache_ttl', 300)
        self.upstream_dns = config.get('server', {}).get('upstream_dns', '8.8.8.8')
        self.block_ip = config.get('server', {}).get('block_ip', '0.0.0.0')
        
        # Load AI model
        self.ai_model = self._load_ai_model()
        self.vectorizer = self._load_vectorizer()
        
        # Load domain lists
        self.whitelist = self._load_domain_list('whitelist')
        self.blacklist = self._load_domain_list('blacklist')
        self.ad_domains = self._load_domain_list('ad_domains')
        
        self.logger.info("AI DNS Resolver initialized successfully")
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration"""
        log_config = self.config.get('logging', {})
        level = getattr(logging, log_config.get('level', 'INFO'))
        
        logger = logging.getLogger('ai_dns')
        logger.setLevel(level)
        
        # File handler
        if log_config.get('file'):
            os.makedirs(os.path.dirname(log_config['file']), exist_ok=True)
            file_handler = logging.FileHandler(log_config['file'])
            file_handler.setLevel(level)
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(level)
        formatter = logging.Formatter('%(levelname)s - %(message)s')
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
        return logger
    
    def _load_ai_model(self):
        """Load the trained AI model"""
        model_path = self.config.get('ai_model', {}).get('model_path', 'models/phishing_classifier.joblib')
        try:
            if os.path.exists(model_path):
                return joblib.load(model_path)
            else:
                self.logger.warning(f"AI model not found at {model_path}, using rule-based filtering")
                return None
        except Exception as e:
            self.logger.error(f"Error loading AI model: {e}")
            return None
    
    def _load_vectorizer(self):
        """Load the TF-IDF vectorizer"""
        vectorizer_path = 'models/vectorizer.joblib'
        try:
            if os.path.exists(vectorizer_path):
                return joblib.load(vectorizer_path)
            else:
                self.logger.warning("Vectorizer not found, using rule-based filtering")
                return None
        except Exception as e:
            self.logger.error(f"Error loading vectorizer: {e}")
            return None
    
    def _load_domain_list(self, list_type: str) -> set:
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
                            domains.add(domain)
                self.logger.info(f"Loaded {len(domains)} domains from {list_type}")
            else:
                self.logger.warning(f"Domain list file not found: {file_path}")
        except Exception as e:
            self.logger.error(f"Error loading {list_type}: {e}")
        
        return domains
    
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
        
        # AI-based classification
        if self.ai_model and self.vectorizer:
            try:
                # Extract features from domain
                features = self._extract_domain_features(domain)
                if features:
                    # Vectorize the features
                    feature_text = ' '.join(features)
                    X = self.vectorizer.transform([feature_text])
                    
                    # Predict
                    prediction = self.ai_model.predict(X)[0]
                    confidence = self.ai_model.predict_proba(X)[0].max()
                    
                    threshold = self.config.get('ai_model', {}).get('confidence_threshold', 0.7)
                    
                    if prediction == 1 and confidence > threshold:  # 1 = malicious
                        return True, f"ai_classified_malicious (confidence: {confidence:.2f})"
            except Exception as e:
                self.logger.error(f"AI classification error for {domain}: {e}")
        
        # Rule-based heuristics
        if self._is_suspicious_domain(domain):
            return True, "suspicious_pattern"
        
        return False, "clean"
    
    def _extract_domain_features(self, domain: str) -> list:
        """Extract features from domain for AI classification"""
        features = []
        
        # Basic domain features
        features.append(f"length_{len(domain)}")
        features.append(f"subdomains_{domain.count('.')}")
        
        # Character analysis
        features.append(f"digits_{sum(c.isdigit() for c in domain)}")
        features.append(f"hyphens_{domain.count('-')}")
        features.append(f"underscores_{domain.count('_')}")
        
        # Suspicious patterns
        suspicious_patterns = [
            'secure', 'account', 'login', 'verify', 'update', 'confirm',
            'bank', 'paypal', 'amazon', 'google', 'microsoft', 'apple',
            'support', 'service', 'security', 'alert', 'warning'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in domain:
                features.append(f"contains_{pattern}")
        
        # TLD analysis
        try:
            extracted = tldextract.extract(domain)
            if extracted.suffix:
                features.append(f"tld_{extracted.suffix}")
        except:
            pass
        
        return features
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Rule-based suspicious domain detection"""
        # Check for suspicious patterns
        suspicious_indicators = [
            # Typosquatting patterns
            len(domain) > 50,  # Very long domains
            domain.count('-') > 3,  # Too many hyphens
            domain.count('.') > 4,  # Too many subdomains
            
            # Common phishing patterns
            any(pattern in domain for pattern in [
                'secure-', 'account-', 'login-', 'verify-',
                'update-', 'confirm-', 'bank-', 'paypal-'
            ])
        ]
        
        return any(suspicious_indicators)
    
    def _query_upstream_dns(self, domain: str, qtype: int) -> Optional[DNSRecord]:
        """Query upstream DNS server"""
        try:
            # Create DNS query
            q = DNSRecord.question(domain, qtype)
            
            # Send to upstream DNS
            response = q.send(self.upstream_dns, 53, timeout=5)
            return DNSRecord.parse(response)
        except Exception as e:
            self.logger.error(f"Upstream DNS query failed for {domain}: {e}")
            return None
    
    def _get_cached_response(self, domain: str, qtype: int) -> Optional[DNSRecord]:
        """Get cached DNS response"""
        cache_key = f"{domain}:{qtype}"
        if cache_key in self.cache:
            cached_time, response = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return response
            else:
                del self.cache[cache_key]
        return None
    
    def _cache_response(self, domain: str, qtype: int, response: DNSRecord):
        """Cache DNS response"""
        cache_key = f"{domain}:{qtype}"
        self.cache[cache_key] = (time.time(), response)
    
    def resolve(self, request: DNSRecord, handler) -> Optional[DNSRecord]:
        """Main DNS resolution logic"""
        try:
            # Extract query info
            qname = str(request.q.qname).rstrip('.')
            qtype = request.q.qtype
            
            # Log query if enabled
            if self.config.get('features', {}).get('log_queries', True):
                self.logger.info(f"DNS Query: {qname} (type: {QTYPE[qtype]})")
            
            # Check cache first
            if self.config.get('features', {}).get('cache_responses', True):
                cached_response = self._get_cached_response(qname, qtype)
                if cached_response:
                    self.logger.debug(f"Cache hit for {qname}")
                    return cached_response
            
            # Check if domain should be blocked
            is_blocked, reason = self._is_domain_blocked(qname)
            
            if is_blocked:
                self.logger.warning(f"Blocking {qname} - Reason: {reason}")
                
                # Create blocked response
                response = request.reply()
                if qtype == QTYPE.A:
                    response.add_answer(RR(qname, QTYPE.A, rdata=A(self.block_ip)))
                elif qtype == QTYPE.AAAA:
                    response.add_answer(RR(qname, QTYPE.AAAA, rdata=A("::")))
                else:
                    # For other query types, return NXDOMAIN
                    response.header.rcode = 3  # NXDOMAIN
                
                return response
            
            # Query upstream DNS for clean domains
            upstream_response = self._query_upstream_dns(qname, qtype)
            if upstream_response:
                # Cache the response
                if self.config.get('features', {}).get('cache_responses', True):
                    self._cache_response(qname, qtype, upstream_response)
                
                self.logger.debug(f"Resolved {qname} via upstream DNS")
                return upstream_response
            
            # If upstream fails, return NXDOMAIN
            response = request.reply()
            response.header.rcode = 3  # NXDOMAIN
            return response
            
        except Exception as e:
            self.logger.error(f"DNS resolution error: {e}")
            response = request.reply()
            response.header.rcode = 2  # SERVFAIL
            return response


class AIDNSServer:
    """Main AI DNS Server class"""
    
    def __init__(self, config_file: str = "config.yaml"):
        self.config = self._load_config(config_file)
        self.resolver = AIDNSResolver(self.config)
        self.server = None
        self.logger = self.resolver.logger
    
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
        host = server_config.get('host', '0.0.0.0')
        port = server_config.get('port', 53)
        
        try:
            self.server = DNSServer(
                self.resolver,
                port=port,
                address=host,
                tcp=True,
                udp=True
            )
            
            self.logger.info(f"Starting AI DNS Server on {host}:{port}")
            self.logger.info("Server started successfully. Press Ctrl+C to stop.")
            
            self.server.start()
            
        except KeyboardInterrupt:
            self.logger.info("Shutting down DNS server...")
            self.stop()
        except Exception as e:
            self.logger.error(f"Failed to start DNS server: {e}")
            raise
    
    def stop(self):
        """Stop the DNS server"""
        if self.server:
            self.server.stop()
            self.logger.info("DNS server stopped")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description="AI-Powered DNS Server")
    parser.add_argument("--config", default="config.yaml", help="Configuration file path")
    parser.add_argument("--host", help="Server host (overrides config)")
    parser.add_argument("--port", type=int, help="Server port (overrides config)")
    
    args = parser.parse_args()
    
    # Create and start server
    server = AIDNSServer(args.config)
    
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
