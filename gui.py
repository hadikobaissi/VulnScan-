import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
from vulncan import VulnScanner
import json


class VulnScanGUI:
    def __init__(self, root):
        """
        Initialize the GUI
        """
        self.root = root
        self.root.title("VulnScan Pro - Vulnerability Scanner")
        self.root.geometry("800x600")
        self.root.configure(bg='#f0f0f0')
        
        # Initialize scanner
        self.scanner = VulnScanner()
        self.scan_results = None
        self.scan_running = False
        
        # Create GUI elements
        self.create_widgets()

    def create_widgets(self):
        """
        Create all GUI widgets
        """
        # Main title
        title_label = tk.Label(
            self.root, 
            text="VulnScan Pro", 
            font=("Arial", 20, "bold"),
            bg='#f0f0f0',
            fg='#333333'
        )
        title_label.pack(pady=10)
        
        # Input frame
        input_frame = ttk.Frame(self.root)
        input_frame.pack(pady=10, padx=20, fill='x')
        
        # Target input
        tk.Label(input_frame, text="Target IP/Range:", font=("Arial", 12)).grid(row=0, column=0, sticky='w', padx=(0, 10))
        self.target_entry = tk.Entry(input_frame, font=("Arial", 12), width=30)
        self.target_entry.grid(row=0, column=1, padx=(0, 10))
        self.target_entry.insert(0, "127.0.0.1")  # Default to localhost
        
        # Shodan API key input
        tk.Label(input_frame, text="Shodan API Key (optional):", font=("Arial", 12)).grid(row=1, column=0, sticky='w', padx=(0, 10), pady=(10, 0))
        self.shodan_entry = tk.Entry(input_frame, font=("Arial", 12), width=30, show="*")
        self.shodan_entry.grid(row=1, column=1, padx=(0, 10), pady=(10, 0))


        # Scan options frame
        options_frame = ttk.Frame(self.root)
        options_frame.pack(pady=10, padx=20, fill='x')
        
        # Checkboxes for scan options
        self.include_shodan = tk.BooleanVar(value=True)
        self.export_results = tk.BooleanVar(value=True)
        
        tk.Checkbutton(options_frame, text="Include Shodan lookup", variable=self.include_shodan, font=("Arial", 10)).grid(row=0, column=0, sticky='w')
        tk.Checkbutton(options_frame, text="Export results to JSON", variable=self.export_results, font=("Arial", 10)).grid(row=0, column=1, sticky='w', padx=(20, 0))
        
        # Buttons frame
        buttons_frame = ttk.Frame(self.root)
        buttons_frame.pack(pady=20)
        
        # Start scan button
        self.scan_button = tk.Button(
            buttons_frame,
            text="Start Vulnerability Scan",
            command=self.start_scan,
            font=("Arial", 12, "bold"),
            bg='#4CAF50',
            fg='white',
            padx=20,
            pady=10
        )
        self.scan_button.pack(side='left', padx=(0, 10))
        
        # Clear results button
        self.clear_button = tk.Button(
            buttons_frame,
            text="Clear Results",
            command=self.clear_results,
            font=("Arial", 12),
            bg='#f44336',
            fg='white',
            padx=20,
            pady=10
        )
        self.clear_button.pack(side='left', padx=(10, 10))
        
        # Export button
        self.export_button = tk.Button(
            buttons_frame,
            text="Export Results",
            command=self.export_results_manual,
            font=("Arial", 12),
            bg='#2196F3',
            fg='white',
            padx=20,
            pady=10,
            state='disabled'
        )
        self.export_button.pack(side='left', padx=(10, 0))

                # Progress bar
        self.progress = ttk.Progressbar(self.root, mode='indeterminate')
        self.progress.pack(pady=10, padx=20, fill='x')
        
        # Results frame
        results_frame = ttk.Frame(self.root)
        results_frame.pack(pady=10, padx=20, fill='both', expand=True)
        
        # Results text area with scrollbar
        tk.Label(results_frame, text="Scan Results:", font=("Arial", 12, "bold")).pack(anchor='w')
        
        self.results_text = scrolledtext.ScrolledText(
            results_frame,
            height=20,
            font=("Consolas", 10),
            bg='#1e1e1e',
            fg='#ffffff',
            insertbackground='white'
        )
        self.results_text.pack(fill='both', expand=True, pady=(5, 0))
        
        # Status bar
        self.status_label = tk.Label(
            self.root,
            text="Ready to scan",
            font=("Arial", 10),
            bg='#e0e0e0',
            relief='sunken',
            anchor='w'
        )
        self.status_label.pack(side='bottom', fill='x')

    def start_scan(self):
        """
        Start the vulnerability scan
        """
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Please enter a target IP or range")
            return
        
        if self.scan_running:
            messagebox.showwarning("Warning", "Scan already in progress")
            return
        
        # Update Shodan API key if provided
        shodan_key = self.shodan_entry.get().strip()
        if shodan_key:
            try:
                import shodan
                self.scanner.shodan_api = shodan.Shodan(shodan_key)
            except Exception as e:
                messagebox.showerror("Shodan Error", f"Failed to initialize Shodan: {e}")
        
        # Start scan in separate thread
        self.scan_running = True
        self.scan_button.config(state='disabled', text='Scanning...')
        self.progress.start()
        self.update_status("Starting scan...")
        
        scan_thread = threading.Thread(target=self.run_scan_thread, args=(target,))
        scan_thread.daemon = True
        scan_thread.start()

    def run_scan_thread(self, target):
        """
        Run scan in background thread
        """
        try:
            include_shodan = self.include_shodan.get()
            export_results = self.export_results.get()
            
            # Run the scan
            self.scan_results = self.scanner.run_full_scan(
                target, 
                include_shodan=include_shodan, 
                export_results=export_results
            )
            
            # Update GUI in main thread
            self.root.after(0, self.scan_completed)
            
        except Exception as e:
            self.root.after(0, lambda: self.scan_error(str(e)))
    def scan_completed(self):
        """
        Handle scan completion
        """
        self.scan_running = False
        self.scan_button.config(state='normal', text='Start Vulnerability Scan')
        self.progress.stop()
        self.export_button.config(state='normal')
        
        if self.scan_results:
            self.update_results()
            total_hosts = len(self.scan_results.get('hosts', []))
            total_vulns = sum(len(host.get('vulnerabilities', [])) for host in self.scan_results.get('hosts', []))
            self.update_status(f"Scan completed: {total_hosts} hosts, {total_vulns} vulnerabilities found")
        else:
            self.update_status("Scan completed with no results")
            self.results_text.delete(1.0, tk.END)
            self.results_text.insert(tk.END, "No results found or scan failed.")

    def update_results(self):
        """
        Display scan results in the text area
        """
        if not self.scan_results:
            return
        
        self.results_text.delete(1.0, tk.END)  # Clear previous results
        
        # Format and display results
        output = "="*60 + "\n"
        output += "VULNSCAN PRO - SCAN RESULTS\n"
        output += "="*60 + "\n\n"
        
        metadata = self.scan_results.get('metadata', {})
        output += f"Scan Time: {metadata.get('scan_time', 'Unknown')}\n"
        output += f"Target: {metadata.get('target', 'Unknown')}\n"
        output += f"Total Hosts: {metadata.get('total_hosts', 0)}\n"
        output += f"Total Vulnerabilities: {metadata.get('total_vulnerabilities', 0)}\n\n"
        
        # Display each host
        for host in self.scan_results.get('hosts', []):
            output += f"Host: {host.get('ip', 'Unknown')} ({host.get('hostname', 'No hostname')})\n"
            output += f"State: {host.get('state', 'Unknown')}\n"
            
            # Display ports
            ports = host.get('ports', [])
            if ports:
                output += f"Open Ports ({len(ports)}):\n"
                for port in ports:
                    output += f"  {port['port']}/{port['protocol']} - {port['service']} {port.get('version', '')}\n"
            
            # Display vulnerabilities
            vulns = host.get('vulnerabilities', [])
            if vulns:
                output += f"\nVULNERABILITIES FOUND ({len(vulns)}):\n"
                for vuln in vulns:
                    output += f"      {vuln.get('cve_id', 'Unknown')}\n"
                    output += f"      Severity: {vuln.get('severity', 'Unknown')}\n"
                    output += f"      CVSS: {vuln.get('cvss_score', 'N/A')}\n"
                    output += f"      Port: {vuln.get('affected_port', 'N/A')}\n"
                    output += f"      Description: {vuln.get('description', 'No description')}\n\n"
            else:
                output += "\n No known vulnerabilities found\n"
            
            output += "-"*60 + "\n\n"
        
        self.results_text.insert(tk.END, output)
    
    def clear_results(self):
        """Clear the results display"""
        self.results_text.delete(1.0, tk.END)
        self.scan_results = None
        self.export_button.config(state='disabled')
        self.update_status("Results cleared")
    
    def export_results_manual(self):
        """Manually export results to file"""
        if not self.scan_results:
            messagebox.showwarning("Warning", "No results to export")
            return
        
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'w') as f:
                    json.dump(self.scan_results, f, indent=2)
                messagebox.showinfo("Success", f"Results exported to {filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Export failed: {e}")
    
    def scan_error(self, error_msg):
        """Handle scan errors"""
        self.scan_running = False
        self.scan_button.config(state='normal', text='Start Vulnerability Scan')
        self.progress.stop()
        self.update_status("Scan failed")
        messagebox.showerror("Scan Error", f"Scan failed: {error_msg}")
    
    def update_status(self, message):
        """Update status bar"""
        self.status_label.config(text=message)

# Main function to run the GUI
def main():
    root = tk.Tk()
    app = VulnScanGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()



        
