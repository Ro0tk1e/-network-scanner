# -network-scanner
Python-based security automation tool designed to identify and assess the security posture of Internet of  a network.
It acts as a wrapper for Nmap, the industry-standard network mapper. Instead of performing a generic scan, it uses a curated list of ports and specialized scripts (NSE) that are most relevant to smart devices, cameras, and controllers.

It automates three main stages:
Scanning: Probes specific ports used by IoT protocols.
Fingerprinting: Identifies the service version and potential vulnerabilities (like default passwords).
Reporting: Parses technical XML data into a human-readable "Security Assessment Report."
# Replace <target> with an IP address (e.g., 127.0.0.1)
python3 iot_scanner.py <target>
