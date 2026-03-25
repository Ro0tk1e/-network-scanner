import argparse
import subprocess
import xml.etree.ElementTree as ET
import os

def check_dependencies():
    """Ensure Nmap is installed and available in the system PATH."""
    try:
        subprocess.run(["nmap", "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        print("Error: Nmap is not installed or not in your PATH. Please install it first.")
        exit(1)

def run_nmap_scan(target, output_file="iot_scan_results.xml"):
    """Run an Nmap scan targeted at common IoT ports and vulnerabilities."""
    print(f"[*] Starting IoT Security Assessment on: {target}")
    
    # Expanded list of common IoT and basic service ports:
    # 21(FTP), 22(SSH), 23(Telnet), 80(HTTP), 443(HTTPS), 554(RTSP - Cameras),
    # 1883(MQTT - IoT), 5683(CoAP - IoT), 8080(HTTP-proxy), 8266(ESP8266 IoT),
    # 1900(UPnP), 5353(mDNS), 47808(BACnet), 161(SNMP), 32764(Backdoor)
    ports = "21,22,23,80,443,554,1883,5683,1900,5353,8080,8266,47808,161,32764"
    
    # Nmap scripts to check for vulnerabilities and gather info
    scripts = "ftp-anon,http-title,telnet-brute,http-default-accounts,snmp-sysdescr,upnp-info"
    
    cmd = [
        "nmap", 
        "-p", ports,
        "-sV", # Probe open ports to determine service/version info
        "--script", scripts,
        "-oX", output_file, # Output in XML format for parsing
        "--stats-every", "10s", # Periodic progress updates
        target
    ]
    
    print(f"[*] Running command: {' '.join(cmd)}\n")
    
    # Using Popen to stream output for real-time progress
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    
    if process.stdout is not None:
        for line in process.stdout:
            line = line.strip()
            if line:
                # Filter output to show progress or interesting bits
                if "Scanning" in line or "Stats:" in line or "Nmap scan report for" in line:
                    print(f"    [Nmap] {line}")
                elif "Discovered open port" in line:
                    print(f"    [+] {line}")

    process.wait()
    
    if process.returncode != 0:
        print(f"\n[!] Scan failed with return code {process.returncode}")
        exit(process.returncode)
        
    print(f"\n[*] Scan complete. Results saved to {output_file}")
    return output_file

def parse_and_report(xml_file):
    """Parse the Nmap XML output and generate a formatted security report."""
    print("\n" + "="*60)
    print("             IoT Security Assessment Report             ")
    print("="*60)
    
    try:
        tree = ET.parse(xml_file)
    except FileNotFoundError:
        print(f"[!] Could not find {xml_file}. Parsing failed.")
        return
        
    root = tree.getroot()
    
    hosts = root.findall('host')
    if not hosts:
        print("\n[-] No hosts were found to be 'up'. Check the target IP/subnet.")
        return

    for host in hosts:
        status = host.find('status').get('state')
        if status != 'up': 
            continue
            
        address_elem = host.find("address[@addrtype='ipv4']")
        if address_elem is None:
            address_elem = host.find('address')
        ip = address_elem.get('addr') if address_elem is not None else 'Unknown'
        
        hostnames = [hn.get('name') for hn in host.findall('./hostnames/hostname')]
        hostname_str = f" ({', '.join(hostnames)})" if hostnames else ""
        
        print(f"\n[+] Target Device: {ip}{hostname_str}")
        
        ports = host.findall('./ports/port')
        open_ports = []
        weak_defaults = []
        unencrypted_services = []
        
        for port in ports:
            state = port.find('state').get('state')
            if state != 'open': 
                continue
                
            port_id = port.get('portid')
            protocol = port.get('protocol')
            service = port.find('service')
            service_name = service.get('name') if service is not None else 'unknown'
            product = service.get('product') if service is not None else ''
            version = service.get('version') if service is not None else ''
            
            service_desc = f"{service_name}"
            if product:
                service_desc += f" - {product} {version}".strip()
                
            open_ports.append(f"Port {port_id}/{protocol}: {service_desc}")
            
            # Check for unencrypted protocols
            if port_id in ['21', '23', '80']:
                unencrypted_services.append(f"Port {port_id} ({service_name}) transfers data in plaintext.")
                
            # Check script outputs for weaknesses mapped from nmap scripts
            for script in port.findall('./script'):
                script_id = script.get('id')
                output = script.get('output')
                
                if script_id == 'ftp-anon' and output and 'Anonymous FTP login allowed' in output:
                    weak_defaults.append(f"Anonymous FTP allowed on port {port_id}")
                elif script_id == 'telnet-brute' and output and 'Valid credentials' in output:
                    weak_defaults.append(f"Weak telnet credentials found on port {port_id}")
                elif script_id == 'http-default-accounts' and output and 'found' in output.lower():
                    weak_defaults.append(f"Default HTTP accounts discovered on port {port_id}")
                elif script_id == 'upnp-info' and output:
                     open_ports.append(f"Port {port_id} (UPnP): {output.splitlines()[0] if output else 'Info found'}")
                elif script_id == 'snmp-sysdescr' and output:
                     open_ports.append(f"Port {port_id} (SNMP): {output.strip()}")
        
        # --- Section 1: Open Ports ---
        print("\n  [1] Key Findings: Open Ports")
        if open_ports:
            for op in open_ports:
                print(f"      - {op}")
            print("\n      ! Devices commonly have unnecessary ports exposed, increasing the attack surface.")
        else:
            print("      - No commonly exposed IoT ports found open.")
            
        # --- Section 2: Weak Defaults ---
        print("\n  [2] Key Findings: Weak Defaults")
        if weak_defaults:
            for wd in weak_defaults:
                print(f"      - {wd}")
            print("\n      ! Default configurations were left unchanged (e.g. anonymous access), allowing easy entry.")
        else:
            print("      - No obvious weak default credentials discovered via automation scripts.")
            print("      ! Manual verification (e.g., testing default web logins like admin:admin) is recommended.")
            
        # --- Section 3: Unencrypted Data ---
        print("\n  [3] Key Findings: Unencrypted Data")
        if unencrypted_services:
            for us in unencrypted_services:
                print(f"      - {us}")
            print("\n      ! Traffic on these ports may contain unencrypted information visible in packet captures (e.g., via Wireshark).")
        else:
            print("      - No common plaintext services detected (FTP, Telnet, HTTP).")

    # --- Recommendations & Conclusion ---
    print("\n" + "="*60)
    print("                 Recommendations & Conclusion                 ")
    print("="*60)
    print(" 1. Change Defaults: Replace default usernames and passwords immediately.")
    print(" 2. Use Strong Passwords: Use long, unique passwords or passphrases per device.")
    print(" 3. Enable Encryption: Use HTTPS/TLS for web interfaces and encrypted protocols for data.")
    print(" 4. Keep Firmware Updated: Apply vendor security updates and disable unused services.")
    print("\n Final Note: Regular security testing (e.g., with Kali Linux, Nmap, Wireshark)")
    print(" helps identify risks early. Small changes dramatically reduce risk.\n")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="IoT Security Assessment Automation Script")
    parser.add_argument("target", help="Target IP address or subnet (e.g., 192.168.1.100 or 10.0.0.0/24)")
    parser.add_argument("-o", "--output", help="Output XML filename for scan results", default="iot_scan_results.xml")
    
    args = parser.parse_args()
    
    check_dependencies()
    xml_out_path = run_nmap_scan(args.target, args.output)
    parse_and_report(xml_out_path)
