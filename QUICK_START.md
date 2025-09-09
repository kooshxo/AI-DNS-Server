# AI DNS Server - Quick Start Guide

## 🚀 Your AI DNS Server is Running!

The AI DNS Server has been successfully set up and is ready to block phishing sites and ads by redirecting them to `0.0.0.0`.

## 📊 What's Working

✅ **DNS Server**: Running on `127.0.0.1:5353`  
✅ **Domain Lists**: 41 whitelist, 13 blacklist, 15 ad domains  
✅ **AI Classification**: Rule-based suspicious domain detection  
✅ **Logging**: All queries and blocks are logged  
✅ **Caching**: DNS responses are cached for performance  

## 🛡️ Protection Features

### Currently Blocked:
- **Phishing Domains**: `malware.com`, `phishing.net`, `scam.org`
- **Ad Domains**: `doubleclick.net`, `googleadservices.com`, `amazon-adsystem.com`
- **Suspicious Patterns**: Domains with suspicious naming patterns
- **Blacklisted Sites**: Known malicious domains

### Always Allowed:
- **Major Sites**: `google.com`, `facebook.com`, `amazon.com`, `microsoft.com`
- **Development**: `github.com`, `stackoverflow.com`
- **Entertainment**: `youtube.com`, `netflix.com`, `spotify.com`

## 🔧 How to Use

### 1. Configure Your System DNS
**Windows:**
1. Open Network and Sharing Center
2. Change adapter settings
3. Right-click your connection → Properties
4. Select "Internet Protocol Version 4 (TCP/IPv4)" → Properties
5. Set DNS server to `127.0.0.1`

**Alternative (for testing):**
- Use `127.0.0.1:5353` as a secondary DNS server
- Or use it only for specific applications

### 2. Server Commands
```bash
# Start the server
python simple_dns_server.py --host 127.0.0.1 --port 5353

# Test domain resolution
python test_dns.py --test resolution

# View domain lists
python test_dns.py --test lists

# Test client
python dns_client_test.py
```

### 3. Manage Domain Lists
```bash
# Add domain to blacklist
echo "malicious-site.com" >> data/blacklist.txt

# Add domain to whitelist  
echo "trusted-site.com" >> data/whitelist.txt

# Add ad domain
echo "ads.example.com" >> data/ad_domains.txt
```

## 📈 Monitoring

### View Logs
The server logs all DNS queries and blocks:
- **INFO**: Normal DNS queries
- **WARNING**: Blocked domains with reason
- **DEBUG**: Detailed query information

### Test Results
From our test run:
```
google.com                          -> 142.251.40.206  (ALLOWED) - resolved
facebook.com                        -> 57.144.180.1    (ALLOWED) - resolved
malware.com                         -> 0.0.0.0         (BLOCKED) - blacklisted
doubleclick.net                     -> 0.0.0.0         (BLOCKED) - ad_domain
secure-paypal-verification.com      -> 0.0.0.0         (BLOCKED) - blacklisted
example.com                         -> 23.192.228.84   (ALLOWED) - resolved
```

## 🎯 What's Next

### For Full AI Features:
1. Install ML dependencies: `pip install scikit-learn numpy pandas`
2. Train the AI model: `python main.py train`
3. Use the full server: `python main.py server`

### For Production Use:
1. Run as administrator/sudo for port 53
2. Set up as a system service
3. Configure firewall rules
4. Set up log rotation

## 🔍 Current Status

- **Server**: ✅ Running on port 5353
- **Domain Lists**: ✅ Loaded and active
- **Blocking**: ✅ Phishing and ads blocked
- **Logging**: ✅ All queries logged
- **Performance**: ✅ Caching enabled

## 🛠️ Troubleshooting

**Server won't start:**
- Check if port 5353 is available
- Run as administrator for port 53
- Check firewall settings

**Domains not blocking:**
- Verify domain is in blacklist/ad_domains
- Check server logs for decision reasons
- Restart server after list changes

**DNS not resolving:**
- Verify DNS server is running
- Check system DNS configuration
- Test with `nslookup` or `dig`

## 📞 Support

The AI DNS Server is now protecting your network! Monitor the logs to see blocked domains and adjust the domain lists as needed.

**Happy browsing with AI-powered protection! 🛡️🤖**
