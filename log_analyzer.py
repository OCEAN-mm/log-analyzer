#!/usr/bin/env python3
"""
Log Analysis Tool - SSH Brute Force Detector
Cybersecurity Project #2
Author: OCEAN-mm
Description: Analyzes authentication logs to detect brute force attacks
"""

import re
import csv
from datetime import datetime
from collections import defaultdict, Counter
import os
import sys

class LogAnalyzer:
    def __init__(self):
        self.failed_logins = []
        self.successful_logins = []
        self.suspicious_ips = {}
        self.attack_patterns = {}
        
    def parse_auth_log(self, log_file="/var/log/auth.log"):
        """
        Parse authentication log file for SSH login attempts
        """
        if not os.path.exists(log_file):
            print(f"[!] Log file not found: {log_file}")
            print("[*] Creating sample log for demonstration...")
            self.create_sample_log()
            log_file = "sample_auth.log"
        
        print(f"[*] Analyzing {log_file}...")
        
        # Regular expression patterns for SSH logs
        failed_pattern = r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)"
        invalid_user_pattern = r"Invalid user .* from (\d+\.\d+\.\d+\.\d+)"
        successful_pattern = r"Accepted password for .* from (\d+\.\d+\.\d+\.\d+)"
        
        with open(log_file, 'r') as f:
            for line in f:
                # Extract timestamp if available (assuming syslog format)
                timestamp = self.extract_timestamp(line)
                
                # Check for failed passwords
                match = re.search(failed_pattern, line)
                if match:
                    ip = match.group(1)
                    self.failed_logins.append({
                        'timestamp': timestamp,
                        'ip': ip,
                        'type': 'failed_password'
                    })
                
                # Check for invalid users
                match = re.search(invalid_user_pattern, line)
                if match:
                    ip = match.group(1)
                    self.failed_logins.append({
                        'timestamp': timestamp,
                        'ip': ip,
                        'type': 'invalid_user'
                    })
                
                # Check for successful logins
                match = re.search(successful_pattern, line)
                if match:
                    ip = match.group(1)
                    self.successful_logins.append({
                        'timestamp': timestamp,
                        'ip': ip
                    })
        
        print(f"[+] Found {len(self.failed_logins)} failed attempts")
        print(f"[+] Found {len(self.successful_logins)} successful logins")
        
    def extract_timestamp(self, line):
        """Extract timestamp from log line (simple version)"""
        # Common syslog timestamp format: "Jan 15 10:30:45"
        match = re.search(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})', line)
        if match:
            return match.group(1)
        return "unknown"
    
    def create_sample_log(self):
        """Create a sample log file for demonstration"""
        sample_data = [
            'Jan 15 08:23:45 server sshd[1234]: Failed password for root from 192.168.1.100 port 1234',
            'Jan 15 08:23:47 server sshd[1235]: Failed password for admin from 192.168.1.100 port 1235',
            'Jan 15 08:23:50 server sshd[1236]: Invalid user test from 203.0.113.45 port 1236',
            'Jan 15 08:23:52 server sshd[1237]: Failed password for root from 192.168.1.100 port 1237',
            'Jan 15 08:23:55 server sshd[1238]: Invalid user admin from 203.0.113.45 port 1238',
            'Jan 15 08:24:00 server sshd[1239]: Failed password for root from 192.168.1.100 port 1239',
            'Jan 15 08:24:05 server sshd[1240]: Failed password for ubuntu from 203.0.113.45 port 1240',
            'Jan 15 08:24:10 server sshd[1241]: Accepted password for ocean from 192.168.1.50 port 1241',
            'Jan 15 08:24:15 server sshd[1242]: Failed password for root from 45.33.22.11 port 1242',
            'Jan 15 08:24:20 server sshd[1243]: Failed password for root from 45.33.22.11 port 1243',
            'Jan 15 08:24:25 server sshd[1244]: Invalid user guest from 45.33.22.11 port 1244',
            'Jan 15 08:24:30 server sshd[1245]: Failed password for root from 45.33.22.11 port 1245',
            'Jan 15 08:24:35 server sshd[1246]: Failed password for root from 45.33.22.11 port 1246',
        ]
        
        with open("sample_auth.log", 'w') as f:
            for line in sample_data:
                f.write(line + '\n')
        
        print("[+] Created sample_auth.log with test data")
    
    def detect_brute_force(self, threshold=5):
        """
        Detect brute force attacks based on failed attempts per IP
        """
        print(f"\n[*] Detecting brute force attacks (threshold: {threshold} failed attempts)...")
        
        # Count failed attempts by IP
        failed_counter = Counter()
        for attempt in self.failed_logins:
            failed_counter[attempt['ip']] += 1
        
        # Identify suspicious IPs
        self.suspicious_ips = {}
        for ip, count in failed_counter.items():
            if count >= threshold:
                # Find if this IP also had successful login
                successful = any(s['ip'] == ip for s in self.successful_logins)
                self.suspicious_ips[ip] = {
                    'failed_attempts': count,
                    'successful_login': successful,
                    'risk_level': 'HIGH' if count > 10 else 'MEDIUM'
                }
        
        print(f"[+] Found {len(self.suspicious_ips)} suspicious IP(s)")
        
        for ip, data in self.suspicious_ips.items():
            print(f"    → {ip}: {data['failed_attempts']} failures (Risk: {data['risk_level']})")
        
        return self.suspicious_ips
    
    def generate_report(self):
        """
        Generate comprehensive security report
        """
        print("\n" + "="*60)
        print("SECURITY INCIDENT REPORT")
        print("="*60)
        print(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*60)
        
        print(f"\n📊 SUMMARY STATISTICS")
        print(f"   Total Failed Attempts: {len(self.failed_logins)}")
        print(f"   Total Successful Logins: {len(self.successful_logins)}")
        print(f"   Unique Attacking IPs: {len(self.suspicious_ips)}")
        
        print(f"\n🚨 SUSPICIOUS IP ADDRESSES")
        if self.suspicious_ips:
            for ip, data in sorted(self.suspicious_ips.items(), 
                                   key=lambda x: x[1]['failed_attempts'], 
                                   reverse=True):
                status = "⚠️  COMPROMISED" if data['successful_login'] else "🔍 Under Attack"
                print(f"   {ip}: {data['failed_attempts']} attempts - {status} (Risk: {data['risk_level']})")
        else:
            print("   No suspicious IPs detected")
        
        print(f"\n✅ RECOMMENDATIONS")
        print("   1. Block suspicious IPs in firewall")
        print("   2. Implement fail2ban for automatic blocking")
        print("   3. Enforce strong password policies")
        print("   4. Consider moving SSH to non-standard port")
        print("   5. Enable 2FA for SSH access")
        
        print("\n" + "="*60)
    
    def export_to_csv(self, filename=None):
        """
        Export analysis results to CSV
        """
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.csv"
        
        with open(filename, 'w', newline='') as csvfile:
            fieldnames = ['ip', 'failed_attempts', 'successful_login', 'risk_level', 'recommendation']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            
            for ip, data in self.suspicious_ips.items():
                writer.writerow({
                    'ip': ip,
                    'failed_attempts': data['failed_attempts'],
                    'successful_login': data['successful_login'],
                    'risk_level': data['risk_level'],
                    'recommendation': 'Block immediately' if data['risk_level'] == 'HIGH' else 'Monitor closely'
                })
        
        print(f"[+] Security report saved to {filename}")
        return filename
    
    def create_firewall_commands(self):
        """
        Generate commands to block suspicious IPs
        """
        print("\n🛡️ FIREWALL BLOCKING COMMANDS")
        print("   Run these commands to block suspicious IPs:\n")
        
        for ip in self.suspicious_ips.keys():
            print(f"   sudo iptables -A INPUT -s {ip} -j DROP")
            print(f"   # Block {ip}")
        
        print("\n   For persistent blocking (Ubuntu/Debian):")
        print("   sudo apt install iptables-persistent")
        print("   sudo netfilter-persistent save")

def main():
    print("""
    ╔══════════════════════════════════════════╗
    ║     SSH Brute Force Detector v1.0        ║
    ║     Cybersecurity Project #2             ║
    ╚══════════════════════════════════════════╝
    """)
    
    analyzer = LogAnalyzer()
    
    # Check for real log file, use sample if not available
    log_file = "/var/log/auth.log"
    if not os.path.exists(log_file):
        print("[!] No auth.log found. Using sample data for demonstration.")
        analyzer.create_sample_log()
        analyzer.parse_auth_log("sample_auth.log")
    else:
        analyzer.parse_auth_log(log_file)
    
    # Detect brute force attacks
    threshold = 3  # Lower threshold for demonstration
    analyzer.detect_brute_force(threshold)
    
    # Generate reports
    analyzer.generate_report()
    analyzer.export_to_csv()
    analyzer.create_firewall_commands()
    
    print("\n[✓] Analysis complete!")

if __name__ == "__main__":
    main()
