import nmap
import json
import os
from datetime import datetime
import requests
import shodan


class VulnScanner:
    def __init__(self, shodan_api_key=None):
        """
        Initialize the vulnerability scanner
        """
        try:
            self.nm = nmap.PortScanner()
            self.nmap_available = True
        except Exception as e:
            print(f"Warning: Nmap not found. Please install Nmap from https://nmap.org/download.html")
            print(f"Error: {e}")
            self.nm = None
            self.nmap_available = False
            
        self.shodan_api = None
        self.cve_database = self.load_cve_database()
        
        if shodan_api_key:
            try:
                self.shodan_api = shodan.Shodan(shodan_api_key)
            except Exception as e:
                print(f"Failed to initialize Shodan: {e}")

    def load_cve_database(self):
        """
        Load CVE database from JSON file
        """
        try:
            cve_file_path = os.path.join('data', 'cve_db.json')
            with open(cve_file_path, 'r') as file:
                return json.load(file)
        except FileNotFoundError:
            print("CVE database not found. Creating empty database.")
            return {}
        except json.JSONDecodeError:
            print("Invalid JSON in CVE database. Using empty database.")
            return {}

    def create_demo_results(self, target):
        """
        Create demo scan results when Nmap is not available
        """
        print(f"Creating demo results for {target} (Nmap not available)")
        
        # Create realistic demo data based on our sample XML
        demo_results = [
            {
                'ip': '192.168.1.100',
                'hostname': 'web-server.local',
                'state': 'up',
                'ports': [
                    {'port': 22, 'protocol': 'tcp', 'state': 'open', 'service': 'ssh', 'version': '7.4'},
                    {'port': 80, 'protocol': 'tcp', 'state': 'open', 'service': 'http', 'version': 'Apache 2.4.46'},
                    {'port': 443, 'protocol': 'tcp', 'state': 'open', 'service': 'https', 'version': 'Apache 2.4.46'},
                    {'port': 3306, 'protocol': 'tcp', 'state': 'open', 'service': 'mysql', 'version': '5.7.35'}
                ],
                'vulnerabilities': []
            },
            {
                'ip': '192.168.1.105',
                'hostname': 'file-server.local', 
                'state': 'up',
                'ports': [
                    {'port': 139, 'protocol': 'tcp', 'state': 'open', 'service': 'netbios-ssn', 'version': ''},
                    {'port': 445, 'protocol': 'tcp', 'state': 'open', 'service': 'microsoft-ds', 'version': 'SMBv3.1.1'},
                    {'port': 3389, 'protocol': 'tcp', 'state': 'open', 'service': 'ms-wbt-server', 'version': ''},
                ],
                'vulnerabilities': []
            }
        ]
        
        print(f"Demo scan completed. Found {len(demo_results)} hosts.")
        return demo_results

    def scan_network(self, target, scan_type='-sS'):
        """
        Perform network scan using Nmap
        target: IP address or range (e.g., '192.168.1.1' or '192.168.1.0/24')
        scan_type: Nmap scan type (default: SYN scan)
        """
        if not self.nmap_available:
            print("Error: Nmap is not available. Please install Nmap first.")
            print("Download from: https://nmap.org/download.html")
            return self.create_demo_results(target)
        
        print(f"Starting scan of {target}...")
        
        try:
            # Perform the scan
            self.nm.scan(target, arguments=scan_type)
            
            scan_results = []
            
            # Process results for each host
            for host in self.nm.all_hosts():
                host_info = {
                    'ip': host,
                    'hostname': self.nm[host].hostname(),
                    'state': self.nm[host].state(),
                    'ports': [],
                    'vulnerabilities': []
                }
                
                # Get port information
                for protocol in self.nm[host].all_protocols():
                    ports = self.nm[host][protocol].keys()
                    for port in ports:
                        port_state = self.nm[host][protocol][port]['state']
                        service = self.nm[host][protocol][port].get('name', 'unknown')
                        version = self.nm[host][protocol][port].get('version', '')
                        
                        port_info = {
                            'port': port,
                            'protocol': protocol,
                            'state': port_state,
                            'service': service,
                            'version': version
                        }
                        
                        host_info['ports'].append(port_info)
                
                scan_results.append(host_info)
            
            print(f"Scan completed. Found {len(scan_results)} hosts.")
            return scan_results
            
        except Exception as e:
            print(f"Scan failed: {e}")
            return []

    def match_cves(self, scan_results):
        """
        Match discovered services to known CVEs
        """
        print("Matching services to CVE database...")
        
        for host in scan_results:
            for port_info in host['ports']:
                service = port_info['service'].lower()
                version = port_info['version'].lower()
                
                # Look for matching CVEs in our database
                for cve_id, cve_data in self.cve_database.items():
                    affected_services = cve_data.get('affected_services', [])
                    
                    # Check if this service is affected
                    for affected_service in affected_services:
                        service_name = affected_service.get('service', '').lower()
                        version_range = affected_service.get('versions', [])
                        
                        # Simple service name matching
                        if service_name in service or service in service_name:
                            # Simple version matching
                            version_match = True
                            if version_range and version:
                                version_match = any(v in version for v in version_range)
                            
                            if version_match:
                                vulnerability = {
                                    'cve_id': cve_id,
                                    'description': cve_data.get('description', ''),
                                    'severity': cve_data.get('severity', 'Unknown'),
                                    'cvss_score': cve_data.get('cvss_score', 0),
                                    'affected_port': port_info['port'],
                                    'affected_service': service
                                }
                                host['vulnerabilities'].append(vulnerability)
        
        return scan_results

    def shodan_lookup(self, ip_address):
        """
        Look up additional information using Shodan API
        """
        if not self.shodan_api:
            return None
            
        try:
            print(f"Looking up {ip_address} in Shodan...")
            host_info = self.shodan_api.host(ip_address)
            
            shodan_data = {
                'country': host_info.get('country_name', 'Unknown'),
                'city': host_info.get('city', 'Unknown'),
                'isp': host_info.get('isp', 'Unknown'),
                'organization': host_info.get('org', 'Unknown'),
                'vulnerabilities': host_info.get('vulns', []),
                'last_update': host_info.get('last_update', 'Unknown')
            }
            
            return shodan_data
            
        except Exception as e:
            print(f"Shodan lookup failed for {ip_address}: {e}")
            return None

    def export_results(self, scan_results, filename=None):
        """
        Export scan results to JSON file
        """
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"vulnscan_results_{timestamp}.json"
        
        output_path = os.path.join('output', filename)
        
        # Create output directory if it doesn't exist
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        try:
            with open(output_path, 'w') as file:
                json.dump(scan_results, file, indent=2)
            print(f"Results exported to {output_path}")
            return output_path
        except Exception as e:
            print(f"Export failed: {e}")
            return None

    def run_full_scan(self, target, include_shodan=True, export_results=True):
        """
        Run a complete vulnerability scan
        """
        print("=" * 50)
        print("VulnScan Pro - Starting Full Scan")
        print("=" * 50)
        
        # Step 1: Network scan
        scan_results = self.scan_network(target)
        if not scan_results:
            print("No hosts found or scan failed.")
            return None
        
        # Step 2: Match CVEs
        scan_results = self.match_cves(scan_results)
        
        # Step 3: Shodan lookup (optional)
        if include_shodan and self.shodan_api:
            for host in scan_results:
                shodan_data = self.shodan_lookup(host['ip'])
                if shodan_data:
                    host['shodan_info'] = shodan_data
                    # Add Shodan vulnerabilities to our list
                    for vuln in shodan_data.get('vulnerabilities', []):
                        shodan_vuln = {
                            'cve_id': vuln,
                            'description': f'Shodan-reported vulnerability: {vuln}',
                            'severity': 'Unknown',
                            'cvss_score': 0,
                            'source': 'Shodan'
                        }
                        host['vulnerabilities'].append(shodan_vuln)
        
        # Step 4: Add scan metadata
        scan_metadata = {
            'scan_time': datetime.now().isoformat(),
            'target': target,
            'total_hosts': len(scan_results),
            'total_vulnerabilities': sum(len(host['vulnerabilities']) for host in scan_results)
        }
        
        final_results = {
            'metadata': scan_metadata,
            'hosts': scan_results
        }
        
        # Step 5: Export results
        if export_results:
            self.export_results(final_results)
        
        print(f"Scan complete! Found {scan_metadata['total_vulnerabilities']} vulnerabilities across {scan_metadata['total_hosts']} hosts.")
        return final_results


# Example usage and testing
if __name__ == "__main__":
    # Example of how to use the scanner
    scanner = VulnScanner()
    
    # Example scan of localhost
    results = scanner.run_full_scan("127.0.0.1")
    
    if results:
        print("\n" + "="*50)
        print("SCAN SUMMARY:")
        print("="*50)
        for host in results['hosts']:
            print(f"\nHost: {host['ip']} ({host['hostname']})")
            print(f"Open ports: {len(host['ports'])}")
            print(f"Vulnerabilities found: {len(host['vulnerabilities'])}")
            
            if host['vulnerabilities']:
                print("Vulnerabilities:")
                for vuln in host['vulnerabilities']:
                    print(f"  - {vuln['cve_id']}: {vuln['description']}")
