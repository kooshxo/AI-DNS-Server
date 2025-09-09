#!/usr/bin/env python3
"""
AI DNS Server - Main Entry Point
"""
import sys
import os
import argparse
import logging
from pathlib import Path

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from dns_server import AIDNSServer
from model_trainer import PhishingModelTrainer
from domain_manager import DomainManager


def setup_logging():
    """Setup basic logging"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('ai_dns_server.log')
        ]
    )


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="AI-Powered DNS Server for blocking phishing and ads",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py server                    # Start DNS server
  python main.py train                     # Train AI model
  python main.py domain add google.com whitelist  # Add domain to whitelist
  python main.py domain update phishing   # Update phishing domains
  python main.py setup                     # Initial setup
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Server command
    server_parser = subparsers.add_parser('server', help='Start DNS server')
    server_parser.add_argument('--config', default='config.yaml', help='Configuration file')
    server_parser.add_argument('--host', help='Server host (overrides config)')
    server_parser.add_argument('--port', type=int, help='Server port (overrides config)')
    
    # Train command
    train_parser = subparsers.add_parser('train', help='Train AI model')
    train_parser.add_argument('--model', choices=['random_forest', 'logistic_regression', 'svm'], 
                             default='random_forest', help='Model type to train')
    train_parser.add_argument('--predict', help='Predict a single domain')
    
    # Domain management commands
    domain_parser = subparsers.add_parser('domain', help='Domain list management')
    domain_subparsers = domain_parser.add_subparsers(dest='domain_action', help='Domain actions')
    
    # Add domain
    add_parser = domain_subparsers.add_parser('add', help='Add domain to list')
    add_parser.add_argument('domain', help='Domain to add')
    add_parser.add_argument('list_type', choices=['whitelist', 'blacklist', 'ad_domains', 'phishing_domains', 'legitimate_domains'],
                           help='Type of domain list')
    
    # Remove domain
    remove_parser = domain_subparsers.add_parser('remove', help='Remove domain from list')
    remove_parser.add_argument('domain', help='Domain to remove')
    remove_parser.add_argument('list_type', choices=['whitelist', 'blacklist', 'ad_domains', 'phishing_domains', 'legitimate_domains'],
                              help='Type of domain list')
    
    # List domains
    list_parser = domain_subparsers.add_parser('list', help='List domains in list')
    list_parser.add_argument('list_type', choices=['whitelist', 'blacklist', 'ad_domains', 'phishing_domains', 'legitimate_domains'],
                            help='Type of domain list')
    list_parser.add_argument('--limit', type=int, default=50, help='Limit number of domains to show')
    
    # Update domains
    update_parser = domain_subparsers.add_parser('update', help='Update domain lists')
    update_parser.add_argument('list_type', choices=['phishing_domains', 'ad_domains'],
                              help='Type of domain list to update')
    
    # Stats
    stats_parser = domain_subparsers.add_parser('stats', help='Show domain list statistics')
    
    # Setup command
    setup_parser = subparsers.add_parser('setup', help='Initial setup')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    setup_logging()
    logger = logging.getLogger(__name__)
    
    try:
        if args.command == 'server':
            logger.info("Starting AI DNS Server...")
            server = AIDNSServer(args.config)
            
            # Override config with command line arguments
            if args.host:
                server.config['server']['host'] = args.host
            if args.port:
                server.config['server']['port'] = args.port
            
            server.start()
            
        elif args.command == 'train':
            logger.info("Training AI model...")
            trainer = PhishingModelTrainer()
            
            if args.predict:
                # Load existing model and predict
                try:
                    trainer.model = trainer._load_ai_model()
                    trainer.vectorizer = trainer._load_vectorizer()
                    
                    result = trainer.predict_domain(args.predict)
                    print(f"Domain: {result['domain']}")
                    print(f"Prediction: {result['prediction']}")
                    print(f"Confidence: {result['confidence']:.4f}")
                    print(f"Malicious Probability: {result['malicious_probability']:.4f}")
                except Exception as e:
                    logger.error(f"Error predicting domain: {e}")
                    return 1
            else:
                # Train model
                results = trainer.train_model(args.model)
                print(f"Training completed with accuracy: {results['accuracy']:.4f}")
                
        elif args.command == 'domain':
            manager = DomainManager()
            
            if args.domain_action == 'add':
                manager.add_domain(args.domain, args.list_type)
                print(f"Added {args.domain} to {args.list_type}")
                
            elif args.domain_action == 'remove':
                manager.remove_domain(args.domain, args.list_type)
                print(f"Removed {args.domain} from {args.list_type}")
                
            elif args.domain_action == 'list':
                domains = manager.list_domains(args.list_type, args.limit)
                print(f"\n{args.list_type.upper()} ({len(domains)} domains):")
                for domain in domains:
                    print(f"  {domain}")
                    
            elif args.domain_action == 'update':
                if args.list_type == 'phishing_domains':
                    manager.update_phishing_lists()
                elif args.list_type == 'ad_domains':
                    manager.update_ad_lists()
                print(f"Updated {args.list_type}")
                
            elif args.domain_action == 'stats':
                stats = manager.get_stats()
                print("\nDomain List Statistics:")
                for list_type, count in stats.items():
                    print(f"  {list_type}: {count} domains")
                    
        elif args.command == 'setup':
            logger.info("Running initial setup...")
            
            # Create necessary directories
            os.makedirs('data', exist_ok=True)
            os.makedirs('models', exist_ok=True)
            os.makedirs('logs', exist_ok=True)
            
            # Create initial domain lists
            manager = DomainManager()
            manager.create_initial_lists()
            
            # Train initial model
            trainer = PhishingModelTrainer()
            results = trainer.train_model()
            
            print("Setup completed successfully!")
            print(f"AI model trained with accuracy: {results['accuracy']:.4f}")
            print("\nNext steps:")
            print("1. Configure your system to use this DNS server")
            print("2. Start the server: python main.py server")
            print("3. Monitor logs for blocked domains")
            
    except KeyboardInterrupt:
        logger.info("Operation cancelled by user")
        return 0
    except Exception as e:
        logger.error(f"Error: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())
