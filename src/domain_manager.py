"""
Domain List Management for AI DNS Server
"""
import os
import requests
import logging
from typing import List, Set, Dict
from urllib.parse import urlparse
import time
from datetime import datetime, timedelta


class DomainManager:
    """Manages domain lists for the AI DNS server"""
    
    def __init__(self, data_dir: str = "data"):
        self.data_dir = data_dir
        self.logger = self._setup_logging()
        self._ensure_data_directory()
        
        # Domain list files
        self.whitelist_file = os.path.join(data_dir, "whitelist.txt")
        self.blacklist_file = os.path.join(data_dir, "blacklist.txt")
        self.ad_domains_file = os.path.join(data_dir, "ad_domains.txt")
        self.phishing_domains_file = os.path.join(data_dir, "phishing_domains.txt")
        self.legitimate_domains_file = os.path.join(data_dir, "legitimate_domains.txt")
        
    def _setup_logging(self) -> logging.Logger:
        """Setup logging"""
        logging.basicConfig(level=logging.INFO)
        return logging.getLogger(__name__)
    
    def _ensure_data_directory(self):
        """Ensure data directory exists"""
        os.makedirs(self.data_dir, exist_ok=True)
    
    def _load_domain_list(self, file_path: str) -> Set[str]:
        """Load domains from a file"""
        domains = set()
        
        if os.path.exists(file_path):
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        domain = line.strip().lower()
                        if domain and not domain.startswith('#'):
                            # Remove any protocol or path
                            domain = self._clean_domain(domain)
                            if domain:
                                domains.add(domain)
            except Exception as e:
                self.logger.error(f"Error loading {file_path}: {e}")
        
        return domains
    
    def _save_domain_list(self, domains: Set[str], file_path: str):
        """Save domains to a file"""
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(f"# Domain list updated: {datetime.now().isoformat()}\n")
                f.write(f"# Total domains: {len(domains)}\n\n")
                
                for domain in sorted(domains):
                    f.write(f"{domain}\n")
            
            self.logger.info(f"Saved {len(domains)} domains to {file_path}")
        except Exception as e:
            self.logger.error(f"Error saving {file_path}: {e}")
    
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
    
    def add_domain(self, domain: str, list_type: str):
        """Add domain to specified list"""
        domain = self._clean_domain(domain)
        if not domain:
            self.logger.warning("Invalid domain provided")
            return
        
        file_path = self._get_file_path(list_type)
        domains = self._load_domain_list(file_path)
        
        if domain in domains:
            self.logger.info(f"Domain {domain} already in {list_type}")
            return
        
        domains.add(domain)
        self._save_domain_list(domains, file_path)
        self.logger.info(f"Added {domain} to {list_type}")
    
    def remove_domain(self, domain: str, list_type: str):
        """Remove domain from specified list"""
        domain = self._clean_domain(domain)
        if not domain:
            self.logger.warning("Invalid domain provided")
            return
        
        file_path = self._get_file_path(list_type)
        domains = self._load_domain_list(file_path)
        
        if domain not in domains:
            self.logger.info(f"Domain {domain} not found in {list_type}")
            return
        
        domains.remove(domain)
        self._save_domain_list(domains, file_path)
        self.logger.info(f"Removed {domain} from {list_type}")
    
    def _get_file_path(self, list_type: str) -> str:
        """Get file path for list type"""
        file_paths = {
            'whitelist': self.whitelist_file,
            'blacklist': self.blacklist_file,
            'ad_domains': self.ad_domains_file,
            'phishing_domains': self.phishing_domains_file,
            'legitimate_domains': self.legitimate_domains_file
        }
        
        if list_type not in file_paths:
            raise ValueError(f"Unknown list type: {list_type}")
        
        return file_paths[list_type]
    
    def get_domain_count(self, list_type: str) -> int:
        """Get count of domains in specified list"""
        file_path = self._get_file_path(list_type)
        domains = self._load_domain_list(file_path)
        return len(domains)
    
    def list_domains(self, list_type: str, limit: int = 50) -> List[str]:
        """List domains from specified list"""
        file_path = self._get_file_path(list_type)
        domains = self._load_domain_list(file_path)
        return sorted(list(domains))[:limit]
    
    def update_from_url(self, url: str, list_type: str):
        """Update domain list from URL"""
        try:
            self.logger.info(f"Updating {list_type} from {url}")
            
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            
            domains = set()
            for line in response.text.splitlines():
                domain = line.strip().lower()
                if domain and not domain.startswith('#'):
                    domain = self._clean_domain(domain)
                    if domain:
                        domains.add(domain)
            
            file_path = self._get_file_path(list_type)
            self._save_domain_list(domains, file_path)
            
            self.logger.info(f"Updated {list_type} with {len(domains)} domains from {url}")
            
        except Exception as e:
            self.logger.error(f"Error updating {list_type} from {url}: {e}")
    
    def update_phishing_lists(self):
        """Update phishing domain lists from various sources"""
        phishing_sources = [
            "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
            "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-NEW.txt",
            "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/domains.txt"
        ]
        
        all_phishing_domains = set()
        
        for url in phishing_sources:
            try:
                self.logger.info(f"Fetching phishing domains from {url}")
                response = requests.get(url, timeout=30)
                response.raise_for_status()
                
                for line in response.text.splitlines():
                    domain = line.strip().lower()
                    if domain and not domain.startswith('#'):
                        domain = self._clean_domain(domain)
                        if domain:
                            all_phishing_domains.add(domain)
                
                time.sleep(1)  # Be respectful to servers
                
            except Exception as e:
                self.logger.error(f"Error fetching from {url}: {e}")
        
        # Save combined phishing domains
        self._save_domain_list(all_phishing_domains, self.phishing_domains_file)
        self.logger.info(f"Updated phishing domains list with {len(all_phishing_domains)} domains")
    
    def update_ad_lists(self):
        """Update ad domain lists from various sources"""
        ad_sources = [
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/MobileFilter/sections/adservers.txt"
        ]
        
        all_ad_domains = set()
        
        for url in ad_sources:
            try:
                self.logger.info(f"Fetching ad domains from {url}")
                response = requests.get(url, timeout=30)
                response.raise_for_status()
                
                for line in response.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Parse hosts file format
                        if '\t' in line:
                            parts = line.split('\t')
                            if len(parts) >= 2:
                                domain = self._clean_domain(parts[1])
                                if domain:
                                    all_ad_domains.add(domain)
                        else:
                            # Try to extract domain from line
                            domain = self._clean_domain(line)
                            if domain and '.' in domain:
                                all_ad_domains.add(domain)
                
                time.sleep(1)  # Be respectful to servers
                
            except Exception as e:
                self.logger.error(f"Error fetching from {url}: {e}")
        
        # Save combined ad domains
        self._save_domain_list(all_ad_domains, self.ad_domains_file)
        self.logger.info(f"Updated ad domains list with {len(all_ad_domains)} domains")
    
    def create_initial_lists(self):
        """Create initial domain lists with common domains"""
        
        # Create whitelist with common legitimate domains
        whitelist_domains = {
            'google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com',
            'facebook.com', 'fbcdn.net', 'facebook.net',
            'amazon.com', 'amazonaws.com', 'amazon-adsystem.com',
            'microsoft.com', 'microsoftonline.com', 'live.com', 'outlook.com',
            'apple.com', 'icloud.com', 'apple-dns.net',
            'github.com', 'githubusercontent.com', 'github.io',
            'stackoverflow.com', 'stackexchange.com',
            'reddit.com', 'redditstatic.com', 'redditmedia.com',
            'wikipedia.org', 'wikimedia.org', 'wikidata.org',
            'youtube.com', 'ytimg.com', 'googlevideo.com',
            'twitter.com', 'twimg.com', 't.co',
            'linkedin.com', 'licdn.com',
            'instagram.com', 'cdninstagram.com',
            'netflix.com', 'nflximg.net', 'nflxso.net',
            'spotify.com', 'scdn.co',
            'dropbox.com', 'dropboxapi.com',
            'slack.com', 'slack-edge.com',
            'zoom.us', 'zoomgov.com',
            'adobe.com', 'adobelogin.com',
            'salesforce.com', 'force.com'
        }
        
        self._save_domain_list(whitelist_domains, self.whitelist_file)
        
        # Create blacklist with known malicious domains
        blacklist_domains = {
            'malware.com', 'phishing.net', 'scam.org', 'fake-bank.com',
            'secure-paypal-verification.com', 'amazon-account-update.net',
            'google-security-alert.org', 'microsoft-support-center.info',
            'apple-id-verification.co.uk', 'bank-of-america-secure.com'
        }
        
        self._save_domain_list(blacklist_domains, self.blacklist_file)
        
        # Create ad domains list
        ad_domains = {
            'doubleclick.net', 'googlesyndication.com', 'googleadservices.com',
            'amazon-adsystem.com', 'ads.yahoo.com', 'adsystem.amazon.com',
            'googletagmanager.com', 'googletagservices.com', 'google-analytics.com',
            'facebook.com/tr', 'connect.facebook.net', 'fbcdn.net',
            'scorecardresearch.com', 'quantserve.com', 'outbrain.com',
            'taboola.com', 'adsystem.amazon.com', 'amazon-adsystem.com'
        }
        
        self._save_domain_list(ad_domains, self.ad_domains_file)
        
        self.logger.info("Created initial domain lists")
    
    def get_stats(self) -> Dict[str, int]:
        """Get statistics for all domain lists"""
        stats = {}
        
        list_types = ['whitelist', 'blacklist', 'ad_domains', 'phishing_domains', 'legitimate_domains']
        
        for list_type in list_types:
            stats[list_type] = self.get_domain_count(list_type)
        
        return stats


def main():
    """Main domain manager script"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Domain List Manager")
    parser.add_argument("--action", choices=['add', 'remove', 'list', 'update', 'stats', 'init'], 
                       required=True, help="Action to perform")
    parser.add_argument("--domain", help="Domain to add/remove")
    parser.add_argument("--list-type", choices=['whitelist', 'blacklist', 'ad_domains', 'phishing_domains', 'legitimate_domains'],
                       help="Type of domain list")
    parser.add_argument("--url", help="URL to update from")
    parser.add_argument("--limit", type=int, default=50, help="Limit for list action")
    
    args = parser.parse_args()
    
    manager = DomainManager()
    
    if args.action == 'add':
        if not args.domain or not args.list_type:
            print("Error: --domain and --list-type required for add action")
            return 1
        manager.add_domain(args.domain, args.list_type)
    
    elif args.action == 'remove':
        if not args.domain or not args.list_type:
            print("Error: --domain and --list-type required for remove action")
            return 1
        manager.remove_domain(args.domain, args.list_type)
    
    elif args.action == 'list':
        if not args.list_type:
            print("Error: --list-type required for list action")
            return 1
        domains = manager.list_domains(args.list_type, args.limit)
        print(f"\n{args.list_type.upper()} ({len(domains)} domains):")
        for domain in domains:
            print(f"  {domain}")
    
    elif args.action == 'update':
        if args.list_type == 'phishing_domains':
            manager.update_phishing_lists()
        elif args.list_type == 'ad_domains':
            manager.update_ad_lists()
        elif args.url and args.list_type:
            manager.update_from_url(args.url, args.list_type)
        else:
            print("Error: --url and --list-type required for update action")
            return 1
    
    elif args.action == 'stats':
        stats = manager.get_stats()
        print("\nDomain List Statistics:")
        for list_type, count in stats.items():
            print(f"  {list_type}: {count} domains")
    
    elif args.action == 'init':
        manager.create_initial_lists()
        print("Initial domain lists created")
    
    return 0


if __name__ == "__main__":
    exit(main())
