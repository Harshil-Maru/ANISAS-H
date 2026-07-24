"""
test_pipeline.py

Verification script to test the end-to-end scanning pipeline.
Usage:
    cd backend
    python test_pipeline.py
"""

import sys
import os

from app.modules.scan.pipeline import ScanPipeline
from app.modules.scan.models import ScanRequest

def main():
    print("==================================================")
    print("ANISAS connected pipeline verification test")
    print("==================================================")
    
    pipeline = ScanPipeline()
    
    # Target IP to run the test
    target_ip = sys.argv[1] if len(sys.argv) > 1 else "103.21.59.169"
    print(f"Running pipeline for target: {target_ip}")
    print("This will execute Module 1 (ASN Lookup), Module 2 (Recon), and Module 6 (AI Engine) in sequence.")
    print("Please wait, executing scan...\n")
    
    request = ScanRequest(
        target_ip=target_ip,
        profile="quick",  # Using quick profile for faster execution
        use_llm=True      # Enable LLM summary generation
    )
    
    try:
        report = pipeline.run(request)
        
        print("\n--- Pipeline Execution Summary ---")
        print(f"Target IP:          {report.target_ip}")
        print(f"Scan Profile:       {report.scan_profile}")
        print(f"Stages Completed:   {report.stages_completed}")
        print(f"Stages Failed:      {list(report.errors.keys()) if report.errors else []}")
        print(f"Total Duration:     {report.scan_duration_s} seconds")
        
        if report.asn_data:
            print("\n[Module 1 - ASN Data]")
            print(f"  ASN: {report.asn_data.asn}")
            print(f"  Org: {report.asn_data.organization}")
            
        if report.recon_report:
            print("\n[Module 2 - Recon Report]")
            print(f"  Reachable Hosts:   {len(report.recon_report.hosts)}")
            print(f"  Topology Nodes:    {report.recon_report.topology.total_nodes if report.recon_report.topology else 0}")
            print(f"  Inferred VLANs:    {len(report.recon_report.vlans)}")
            
        if report.module4_data:
            print("\n[Module 4 - Surveillance & IoT Fingerprinting]")
            print(f"  Scanned Port Count: {report.module4_data.scanned_port_count}")
            print(f"  Open Port Count:    {len(report.module4_data.open_ports)}")
            print(f"  Network Risk:       {report.module4_data.network_risk}")
            
        if report.module5_data:
            print("\n[Module 5 - Wireless Network Intelligence]")
            print(f"  Access Points:      {len(report.module5_data.access_points.access_points)}")
            print(f"  Passive Clients:    {len(report.module5_data.clients.clients)}")
            print(f"  Security Posture:   {report.module5_data.report.risk.level if report.module5_data.report else 'N/A'}")

        if report.ai_analysis:
            print("\n[Module 6 - AI/ML Analysis]")
            print(f"  Devices Analyzed:  {report.ai_analysis.devices_analyzed}")
            print(f"  Anomalous Devices: {report.ai_analysis.anomalous_device_count}")
            print(f"  Risk Distribution: {report.ai_analysis.risk_distribution}")
            print(f"  Device Type Counts: {report.ai_analysis.device_type_counts}")
            print(f"  Summary:\n{report.ai_analysis.nl_summary}")
            
    except Exception as e:
        print(f"\n[ERROR] Pipeline run failed: {e}")

if __name__ == "__main__":
    main()
