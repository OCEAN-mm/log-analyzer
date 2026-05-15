# 🔐 SSH Brute Force Detector

**Cybersecurity Portfolio Project #2** | *Python | Log Analysis | Incident Response*

## 🎯 Project Overview
A log analysis tool that detects SSH brute force attacks by parsing authentication logs, identifying suspicious IP addresses, and generating security reports with actionable recommendations.

## 📊 Sample Results

### Detected Threats
|      IP Address   | Failed Attempts | Risk Level |       Action      |
|-------------------|-----------------|------------|-------------------|
| 45.33.22.11       | 5               | HIGH       | Block immediately |
| 192.168.1.100     | 4               | MEDIUM     | Monitor closely   |
| 203.0.113.45      | 3               | MEDIUM     | Monitor closely   |

### Attack Pattern Analysis
- **Total attacks detected**: 11 failed attempts
- **Unique attackers**: 3 IP addresses
- **Successful breaches**: 0

## 🔧 Features
- Parse `/var/log/auth.log` for SSH authentication events
- Detect brute force patterns (multiple failed attempts per IP)
- Identify compromised accounts
- Generate CSV security reports
- Provide firewall blocking commands
- Works with sample data for testing

## 💻 How to Run

```bash
# Clone and setup
git clone https://github.com/OCEAN-mm/log-analyzer
cd log-analyzer
python3 -m venv venv
source venv/bin/activate

# Run the analyzer
python3 log_analyzer.py

# View results
cat security_report_*.csv
