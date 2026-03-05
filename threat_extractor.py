import re
import argparse
import csv
from collections import Counter
from datetime import datetime

def parse_arguments():
    parser = argparse.ArgumentParser(description="Threat Extractor: Identifies and isolates brute-force IPs.")
    parser.add_argument("-l", "--log", required=True, help="Path to the access log file")
    parser.add_argument("-t", "--threshold", type=int, default=5, help="Failed attempts before blocking (Default: 5)")
    parser.add_argument("-o", "--output", default="blocklist.txt", help="Output file for malicious IPs")
    return parser.parse_args()

def extract_threats(log_file, threshold, output_file):
    failed_attempts = []
    
    print(f"[*] Analyzing '{log_file}' for HTTP 401 errors...")
    
    try:
        with open(log_file, "r") as file:
            for line in file:
                if "401" in line:
                    ip_match = re.search(r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    if ip_match:
                        failed_attempts.append(ip_match.group(1))

        tally = Counter(failed_attempts)
        malicious_ips = {ip: count for ip, count in tally.items() if count >= threshold}

        if not malicious_ips:
            print("[+] No threats detected above the threshold.")
            return

        print(f"\n[!] Detected {len(malicious_ips)} malicious IPs. Generating blocklist...")
        
        with open(output_file, "w") as out_file:
            out_file.write(f"# Threat Intel Blocklist generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            out_file.write(f"# Threshold used: {threshold} failed attempts\n\n")
            for ip, count in malicious_ips.items():
                print(f"    -> Flagged: {ip} ({count} attempts)")
                out_file.write(f"deny {ip}; # Failed logins: {count}\n")
                
        print(f"\n[+] Success! Blocklist saved to '{output_file}'.")
        print("[*] Ready for ingestion by firewall (UFW, iptables, or Nginx).")

    except FileNotFoundError:
        print(f"[-] Error: Could not find the file '{log_file}'.")

if __name__ == "__main__":
    args = parse_arguments()
    extract_threats(args.log, args.threshold, args.output)