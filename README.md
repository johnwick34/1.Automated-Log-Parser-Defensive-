# Threat Extractor: Automated Brute-Force Detection

## Overview
**Threat Extractor** is a Python-based defensive security tool designed to parse web server access logs (such as Apache or Nginx) and identify potential brute-force attacks in real-time. 

Instead of manually hunting through thousands of log entries, this script automates the detection of high-frequency `HTTP 401 Unauthorized` errors. Once an attacking IP exceeds a customizable threshold, the tool automatically generates an actionable blocklist formatted for immediate ingestion by firewalls or web servers.

This project simulates the **Detection and Response** phases of a Security Operations Center (SOC) pipeline.

## Features
* **Automated Log Parsing:** Quickly filters large log files for Indicators of Compromise (IoCs).
* **Customizable Thresholds:** Users can define how many failed attempts constitute an "attack" to reduce false positives.
* **Actionable Threat Intelligence:** Automatically generates a time-stamped `.txt` blocklist formatted for Nginx (`deny [IP];`).
* **Command-Line Interface (CLI):** Built with Python's `argparse` for seamless terminal integration and automation.

## Prerequisites
* Python 3.x installed on your machine.
* No external libraries required (uses built-in `re`, `argparse`, `csv`, `collections`, and `datetime`).

## User Manual & Usage
Run the script from your terminal using the following arguments:

| Argument | Flag | Description | Default |
| :--- | :--- | :--- | :--- |
| **--log** | `-l` | **(Required)** Path to the access log file you want to analyze. | *None* |
| **--threshold** | `-t` | *(Optional)* Number of failed attempts before an IP is flagged. | `5` |
| **--output** | `-o` | *(Optional)* Name of the generated blocklist file. | `blocklist.txt` |

### Basic Command:
To run the script with the default threshold (5) and default output file:
```
python threat_extractor.py --log access.log

```

### Advanced Command:

To run the script with a strict threshold of 3 failed attempts and save the output to a custom file:

```
python threat_extractor.py -l access.log -t 3 -o strict_fw_rules.txt

```

## Example Output

**Terminal Execution:**

```
[*] Analyzing 'access.log' for HTTP 401 errors...

[!] Detected 1 malicious IPs. Generating blocklist...
    -> Flagged: 203.0.113.42 (6 attempts)

[+] Success! Blocklist saved to 'blocklist.txt'.
[*] Ready for ingestion by firewall (UFW, iptables, or Nginx).

```

**Generated `blocklist.txt` File:**

```
# Threat Intel Blocklist generated on 2026-03-06 10:15:22
# Threshold used: 5 failed attempts

deny 203.0.113.42; # Failed logins: 6

```

Future Scope

* **Live Tailing:** Add functionality to continuously monitor a live log file instead of scanning a static one.
* **Geo-IP Integration:** Cross-reference flagged IPs with a GeoIP database to identify the origin country of the attackers.
* **Direct Firewall Integration:** Add a feature to pipe the output directly into `iptables` or `ufw` via OS commands.

Disclaimer

This tool was created for educational purposes as part of a cybersecurity portfolio. It is intended for defensive analysis and authorized auditing only.

