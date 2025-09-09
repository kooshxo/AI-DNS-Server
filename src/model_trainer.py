"""
AI Model Trainer for DNS Phishing Detection
"""
import os
import json
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import requests
from urllib.parse import urlparse
import tldextract
import re
from typing import List, Dict, Tuple
import logging


class PhishingModelTrainer:
    """Trainer for phishing domain classification model"""
    
    def __init__(self):
        self.logger = self._setup_logging()
        self.vectorizer = None
        self.model = None
        
    def _setup_logging(self) -> logging.Logger:
        """Setup logging"""
        logging.basicConfig(level=logging.INFO)
        return logging.getLogger(__name__)
    
    def _extract_domain_features(self, domain: str) -> Dict[str, any]:
        """Extract comprehensive features from domain"""
        features = {}
        
        # Basic features
        features['length'] = len(domain)
        features['subdomain_count'] = domain.count('.')
        features['hyphen_count'] = domain.count('-')
        features['digit_count'] = sum(c.isdigit() for c in domain)
        features['vowel_count'] = sum(c.lower() in 'aeiou' for c in domain)
        features['consonant_count'] = sum(c.lower() in 'bcdfghjklmnpqrstvwxyz' for c in domain)
        
        # Character ratios
        if features['length'] > 0:
            features['digit_ratio'] = features['digit_count'] / features['length']
            features['hyphen_ratio'] = features['hyphen_count'] / features['length']
            features['vowel_ratio'] = features['vowel_count'] / features['length']
        
        # Entropy (randomness measure)
        features['entropy'] = self._calculate_entropy(domain)
        
        # Suspicious patterns
        suspicious_patterns = [
            'secure', 'account', 'login', 'verify', 'update', 'confirm',
            'bank', 'paypal', 'amazon', 'google', 'microsoft', 'apple',
            'support', 'service', 'security', 'alert', 'warning', 'urgent',
            'suspended', 'locked', 'expired', 'billing', 'payment'
        ]
        
        for pattern in suspicious_patterns:
            features[f'contains_{pattern}'] = 1 if pattern in domain.lower() else 0
        
        # Typosquatting indicators
        features['has_typosquatting'] = self._detect_typosquatting(domain)
        
        # TLD analysis
        try:
            extracted = tldextract.extract(domain)
            features['tld'] = extracted.suffix
            features['domain_name'] = extracted.domain
            features['subdomain'] = extracted.subdomain
        except:
            features['tld'] = 'unknown'
            features['domain_name'] = domain
            features['subdomain'] = ''
        
        # Domain age (if available)
        features['domain_age_days'] = self._get_domain_age(domain)
        
        # Alexa rank (if available)
        features['alexa_rank'] = self._get_alexa_rank(domain)
        
        return features
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0
        
        # Count character frequencies
        char_counts = {}
        for char in text.lower():
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0
        text_len = len(text)
        for count in char_counts.values():
            probability = count / text_len
            entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _detect_typosquatting(self, domain: str) -> int:
        """Detect potential typosquatting patterns"""
        # Common typosquatting indicators
        typosquatting_patterns = [
            r'[0-9]+[a-z]+[0-9]+',  # Mixed numbers and letters
            r'[a-z]+[0-9]+[a-z]+',  # Mixed letters and numbers
            r'(.)\1{2,}',  # Repeated characters
            r'[a-z]{1,2}[0-9]{3,}',  # Short letters followed by many numbers
        ]
        
        for pattern in typosquatting_patterns:
            if re.search(pattern, domain.lower()):
                return 1
        
        return 0
    
    def _get_domain_age(self, domain: str) -> int:
        """Get domain age in days (placeholder implementation)"""
        # In a real implementation, you would query WHOIS data
        # For now, return a random value for demonstration
        return np.random.randint(0, 3650)  # 0-10 years
    
    def _get_alexa_rank(self, domain: str) -> int:
        """Get Alexa rank (placeholder implementation)"""
        # In a real implementation, you would query Alexa API
        # For now, return a random value for demonstration
        return np.random.randint(1, 1000000)
    
    def _load_training_data(self) -> Tuple[List[str], List[int]]:
        """Load training data from various sources"""
        domains = []
        labels = []
        
        # Load known phishing domains
        phishing_domains = self._load_phishing_domains()
        domains.extend(phishing_domains)
        labels.extend([1] * len(phishing_domains))  # 1 = malicious
        
        # Load legitimate domains
        legitimate_domains = self._load_legitimate_domains()
        domains.extend(legitimate_domains)
        labels.extend([0] * len(legitimate_domains))  # 0 = legitimate
        
        # Load ad domains
        ad_domains = self._load_ad_domains()
        domains.extend(ad_domains)
        labels.extend([1] * len(ad_domains))  # 1 = malicious (ads)
        
        return domains, labels
    
    def _load_phishing_domains(self) -> List[str]:
        """Load known phishing domains"""
        phishing_domains = []
        
        # Load from local file if exists
        if os.path.exists('data/phishing_domains.txt'):
            with open('data/phishing_domains.txt', 'r') as f:
                for line in f:
                    domain = line.strip().lower()
                    if domain and not domain.startswith('#'):
                        phishing_domains.append(domain)
        
        # Add some example phishing domains
        example_phishing = [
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
        
        phishing_domains.extend(example_phishing)
        
        self.logger.info(f"Loaded {len(phishing_domains)} phishing domains")
        return phishing_domains
    
    def _load_legitimate_domains(self) -> List[str]:
        """Load legitimate domains"""
        legitimate_domains = []
        
        # Load from local file if exists
        if os.path.exists('data/legitimate_domains.txt'):
            with open('data/legitimate_domains.txt', 'r') as f:
                for line in f:
                    domain = line.strip().lower()
                    if domain and not domain.startswith('#'):
                        legitimate_domains.append(domain)
        
        # Add some example legitimate domains
        example_legitimate = [
            'google.com',
            'facebook.com',
            'amazon.com',
            'microsoft.com',
            'apple.com',
            'github.com',
            'stackoverflow.com',
            'reddit.com',
            'wikipedia.org',
            'youtube.com',
            'twitter.com',
            'linkedin.com',
            'instagram.com',
            'netflix.com',
            'spotify.com',
            'dropbox.com',
            'slack.com',
            'zoom.us',
            'adobe.com',
            'salesforce.com'
        ]
        
        legitimate_domains.extend(example_legitimate)
        
        self.logger.info(f"Loaded {len(legitimate_domains)} legitimate domains")
        return legitimate_domains
    
    def _load_ad_domains(self) -> List[str]:
        """Load ad domains"""
        ad_domains = []
        
        # Load from local file if exists
        if os.path.exists('data/ad_domains.txt'):
            with open('data/ad_domains.txt', 'r') as f:
                for line in f:
                    domain = line.strip().lower()
                    if domain and not domain.startswith('#'):
                        ad_domains.append(domain)
        
        # Add some example ad domains
        example_ad_domains = [
            'doubleclick.net',
            'googlesyndication.com',
            'googleadservices.com',
            'amazon-adsystem.com',
            'facebook.com/tr',
            'ads.yahoo.com',
            'adsystem.amazon.com',
            'googletagmanager.com',
            'googletagservices.com',
            'google-analytics.com'
        ]
        
        ad_domains.extend(example_ad_domains)
        
        self.logger.info(f"Loaded {len(ad_domains)} ad domains")
        return ad_domains
    
    def _create_feature_matrix(self, domains: List[str]) -> np.ndarray:
        """Create feature matrix from domains"""
        features_list = []
        
        for domain in domains:
            features = self._extract_domain_features(domain)
            features_list.append(features)
        
        # Convert to DataFrame for easier handling
        df = pd.DataFrame(features_list)
        
        # Handle categorical variables
        categorical_cols = ['tld', 'domain_name', 'subdomain']
        for col in categorical_cols:
            if col in df.columns:
                df[col] = df[col].astype('category')
        
        # Create text features for TF-IDF
        text_features = []
        for domain in domains:
            # Create text representation of domain features
            text = f"{domain} "
            features = self._extract_domain_features(domain)
            
            # Add feature names as text
            for key, value in features.items():
                if isinstance(value, (int, float)) and value > 0:
                    text += f"{key}_{value} "
                elif isinstance(value, str) and value:
                    text += f"{key}_{value} "
            
            text_features.append(text.strip())
        
        return df, text_features
    
    def train_model(self, model_type: str = 'random_forest') -> Dict[str, any]:
        """Train the phishing detection model"""
        self.logger.info("Loading training data...")
        domains, labels = self._load_training_data()
        
        if len(domains) < 100:
            self.logger.warning("Insufficient training data. Consider adding more domains.")
        
        self.logger.info("Creating feature matrix...")
        feature_df, text_features = self._create_feature_matrix(domains)
        
        # Create TF-IDF vectorizer for text features
        self.vectorizer = TfidfVectorizer(
            max_features=1000,
            ngram_range=(1, 2),
            stop_words='english'
        )
        
        # Fit vectorizer on text features
        tfidf_matrix = self.vectorizer.fit_transform(text_features)
        
        # Combine numerical and text features
        numerical_features = feature_df.select_dtypes(include=[np.number]).values
        combined_features = np.hstack([numerical_features, tfidf_matrix.toarray()])
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            combined_features, labels, test_size=0.2, random_state=42, stratify=labels
        )
        
        # Train model
        self.logger.info(f"Training {model_type} model...")
        
        if model_type == 'random_forest':
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                class_weight='balanced'
            )
        elif model_type == 'logistic_regression':
            self.model = LogisticRegression(
                random_state=42,
                class_weight='balanced',
                max_iter=1000
            )
        elif model_type == 'svm':
            self.model = SVC(
                kernel='rbf',
                random_state=42,
                class_weight='balanced',
                probability=True
            )
        else:
            raise ValueError(f"Unknown model type: {model_type}")
        
        self.model.fit(X_train, y_train)
        
        # Evaluate model
        y_pred = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        self.logger.info(f"Model accuracy: {accuracy:.4f}")
        self.logger.info("Classification Report:")
        self.logger.info(classification_report(y_test, y_pred))
        
        # Save model and vectorizer
        self._save_model()
        
        return {
            'accuracy': accuracy,
            'classification_report': classification_report(y_test, y_pred),
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist()
        }
    
    def _save_model(self):
        """Save trained model and vectorizer"""
        os.makedirs('models', exist_ok=True)
        
        # Save model
        model_path = 'models/phishing_classifier.joblib'
        joblib.dump(self.model, model_path)
        self.logger.info(f"Model saved to {model_path}")
        
        # Save vectorizer
        vectorizer_path = 'models/vectorizer.joblib'
        joblib.dump(self.vectorizer, vectorizer_path)
        self.logger.info(f"Vectorizer saved to {vectorizer_path}")
    
    def predict_domain(self, domain: str) -> Dict[str, any]:
        """Predict if a domain is malicious"""
        if not self.model or not self.vectorizer:
            raise ValueError("Model not trained. Call train_model() first.")
        
        # Extract features
        feature_df, text_features = self._create_feature_matrix([domain])
        
        # Transform text features
        tfidf_matrix = self.vectorizer.transform(text_features)
        
        # Combine features
        numerical_features = feature_df.select_dtypes(include=[np.number]).values
        combined_features = np.hstack([numerical_features, tfidf_matrix.toarray()])
        
        # Predict
        prediction = self.model.predict(combined_features)[0]
        probabilities = self.model.predict_proba(combined_features)[0]
        
        return {
            'domain': domain,
            'prediction': 'malicious' if prediction == 1 else 'legitimate',
            'confidence': float(probabilities.max()),
            'malicious_probability': float(probabilities[1])
        }


def main():
    """Main training script"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Train AI model for phishing detection")
    parser.add_argument("--model", choices=['random_forest', 'logistic_regression', 'svm'], 
                       default='random_forest', help="Model type to train")
    parser.add_argument("--predict", help="Predict a single domain")
    
    args = parser.parse_args()
    
    trainer = PhishingModelTrainer()
    
    if args.predict:
        # Load existing model and predict
        try:
            trainer.model = joblib.load('models/phishing_classifier.joblib')
            trainer.vectorizer = joblib.load('models/vectorizer.joblib')
            
            result = trainer.predict_domain(args.predict)
            print(f"Domain: {result['domain']}")
            print(f"Prediction: {result['prediction']}")
            print(f"Confidence: {result['confidence']:.4f}")
            print(f"Malicious Probability: {result['malicious_probability']:.4f}")
        except FileNotFoundError:
            print("Model not found. Please train the model first.")
    else:
        # Train model
        results = trainer.train_model(args.model)
        print(f"Training completed with accuracy: {results['accuracy']:.4f}")


if __name__ == "__main__":
    main()
