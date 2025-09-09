# AI DNS Server

An AI-powered DNS server that automatically blocks phishing sites, malware, and advertisements by redirecting them to `0.0.0.0`. The server uses machine learning to classify domains and provides comprehensive domain list management.

## Features

- 🤖 **AI-Powered Classification**: Uses machine learning to detect malicious domains
- 🛡️ **Phishing Protection**: Blocks known and suspected phishing sites
- 📺 **Ad Blocking**: Filters out advertisement domains
- ⚡ **High Performance**: Fast DNS resolution with caching
- 📊 **Comprehensive Logging**: Detailed logs of blocked and allowed domains
- 🔧 **Easy Management**: Simple command-line interface for domain list management
- 📈 **Real-time Updates**: Automatic updates from threat intelligence feeds
- 🎯 **Configurable**: Flexible configuration via YAML files

## Quick Start

### Installation

1. **Clone the repository**:
   ```bash
   git clone <repository-url>
   cd AI-DNS-Server
   ```

2. **Run the installer**:
   ```bash
   python install.py
   ```

3. **Start the server**:
   ```bash
   python main.py server
   ```

4. **Configure your system** to use `127.0.0.1` as your DNS server

### Basic Usage

```bash
# Start the DNS server
python main.py server

# Train the AI model
python main.py train

# Add a domain to blacklist
python main.py domain add malicious-site.com blacklist

# Update phishing domain lists
python main.py domain update phishing

# View domain statistics
python main.py domain stats
```

## Architecture

The AI DNS Server consists of several key components:

### 1. DNS Server (`src/dns_server.py`)
- Handles DNS queries using the `dnslib` library
- Implements caching for improved performance
- Redirects blocked domains to `0.0.0.0`
- Provides comprehensive logging

### 2. AI Model (`src/model_trainer.py`)
- Trains machine learning models to classify domains
- Supports multiple algorithms (Random Forest, Logistic Regression, SVM)
- Extracts features from domain names for classification
- Provides confidence scores for predictions

### 3. Domain Manager (`src/domain_manager.py`)
- Manages whitelist, blacklist, and ad domain lists
- Updates lists from external threat intelligence feeds
- Provides command-line interface for list management

### 4. Configuration System
- YAML-based configuration
- Configurable DNS settings, AI model parameters, and features
- Easy customization for different environments

## Configuration

The server is configured via `config.yaml`:

```yaml
server:
  host: "0.0.0.0"
  port: 53
  upstream_dns: "8.8.8.8"
  block_ip: "0.0.0.0"

ai_model:
  model_path: "models/phishing_classifier.joblib"
  confidence_threshold: 0.7
  retrain_interval: 86400

domains:
  whitelist_file: "data/whitelist.txt"
  blacklist_file: "data/blacklist.txt"
  ad_domains_file: "data/ad_domains.txt"

features:
  block_ads: true
  block_phishing: true
  block_malware: true
  log_queries: true
  cache_responses: true
  cache_ttl: 300
```

## Domain List Management

### Adding Domains
```bash
# Add to whitelist
python main.py domain add google.com whitelist

# Add to blacklist
python main.py domain add malicious-site.com blacklist

# Add ad domain
python main.py domain add ads.example.com ad_domains
```

### Updating Lists
```bash
# Update phishing domains from external sources
python main.py domain update phishing

# Update ad domains
python main.py domain update ad_domains
```

### Viewing Lists
```bash
# List all domains in a list
python main.py domain list blacklist

# Show statistics
python main.py domain stats
```

## AI Model Training

The AI model can be trained on different algorithms:

```bash
# Train with Random Forest (default)
python main.py train

# Train with Logistic Regression
python main.py train --model logistic_regression

# Train with SVM
python main.py train --model svm

# Predict a single domain
python main.py train --predict suspicious-site.com
```

### Model Features

The AI model analyzes domains based on:
- Domain length and structure
- Character patterns and entropy
- Suspicious keywords
- Typosquatting indicators
- TLD analysis
- Domain age and reputation

## System Integration

### Linux (systemd)
```bash
# Enable and start service
sudo systemctl enable ai-dns-server
sudo systemctl start ai-dns-server

# View logs
sudo journalctl -u ai-dns-server -f
```

### Windows
- Use Task Scheduler to run the server at startup
- Or use NSSM (Non-Sucking Service Manager) to create a Windows service

### macOS
- Use launchd to run the server as a daemon
- Or run manually in the background

## DNS Configuration

### Windows
1. Open Network and Sharing Center
2. Change adapter settings
3. Right-click your connection → Properties
4. Select "Internet Protocol Version 4 (TCP/IPv4)" → Properties
5. Set DNS server to `127.0.0.1`

### Linux
```bash
# Edit resolv.conf
sudo nano /etc/resolv.conf
# Add: nameserver 127.0.0.1

# Or use NetworkManager
nmcli connection modify <connection-name> ipv4.dns "127.0.0.1"
```

### macOS
1. System Preferences → Network
2. Select your connection → Advanced
3. DNS tab → Add `127.0.0.1`

## Monitoring and Logs

### Log Files
- `logs/dns_server.log` - Main server logs
- `ai_dns_server.log` - Application logs

### Log Levels
- INFO: Normal operations
- WARNING: Blocked domains
- ERROR: Server errors
- DEBUG: Detailed query information

### Monitoring Queries
```bash
# Follow logs in real-time
tail -f logs/dns_server.log

# Filter blocked domains
grep "Blocking" logs/dns_server.log

# Count blocked domains
grep -c "Blocking" logs/dns_server.log
```

## Performance Optimization

### Caching
- DNS responses are cached for 5 minutes by default
- Cache TTL is configurable in `config.yaml`
- Reduces upstream DNS queries and improves performance

### Resource Usage
- Memory usage scales with cache size and domain lists
- CPU usage is minimal for normal operations
- AI classification adds minimal overhead

## Security Considerations

### Running as Root
- DNS servers typically require root privileges to bind to port 53
- Consider using capabilities or running in a container for better security

### Network Security
- The server only listens on the configured interface
- No authentication is required (standard DNS behavior)
- Consider firewall rules to restrict access

### Data Privacy
- Domain queries are logged locally
- No data is sent to external services (except upstream DNS)
- AI model runs locally

## Troubleshooting

### Common Issues

1. **Permission denied on port 53**
   ```bash
   # Run with sudo
   sudo python main.py server
   ```

2. **DNS not resolving**
   - Check if server is running
   - Verify DNS configuration
   - Check firewall settings

3. **High CPU usage**
   - Reduce logging level
   - Increase cache TTL
   - Optimize domain lists

4. **Model not loading**
   ```bash
   # Retrain the model
   python main.py train
   ```

### Debug Mode
```bash
# Enable debug logging
python main.py server --config config.yaml
# Edit config.yaml to set logging level to DEBUG
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This tool is for educational and research purposes. Users are responsible for ensuring compliance with local laws and regulations. The authors are not responsible for any misuse of this software.

## Support

For issues and questions:
1. Check the troubleshooting section
2. Review the logs for error messages
3. Open an issue on GitHub
4. Check the documentation

## Changelog

### Version 1.0.0
- Initial release
- AI-powered domain classification
- Comprehensive domain list management
- DNS server with caching
- Cross-platform support
- Detailed logging and monitoring