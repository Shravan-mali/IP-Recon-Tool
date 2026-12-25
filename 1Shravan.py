#!/usr/bin/env python3

"""
==============================================================
        ADVANCED CYBER INTELLIGENCE TOOLKIT
                     Version : 5.2
==============================================================

Author      : Shravan Mali (Upgraded)
Language    : Python 3
Platform    : Kali Linux / OS Agnostic

Features
--------
✔ Auto Detect Public IP
✔ Manual Public IP Lookup
✔ Reverse DNS Lookup
✔ IP2Location API Integration
✔ Domain WHOIS Lookup (WhoisXML API)
✔ Domain Reputation Check (WhoisXML API v2)
✔ Risk Score Calculation
✔ Null-Safe JSON & TXT Reporting
✔ Advanced Error Detection

==============================================================
"""

# ============================================================
# IMPORT REQUIRED LIBRARIES
# ============================================================

import os
import json
import time
import socket
import ipaddress
import requests
from datetime import datetime

# Import API keys from external configuration file
from config import API_KEY, WHOIS_API_KEY


# ============================================================
# VALIDATE PUBLIC IP ADDRESS
# ============================================================

def validate_ip(ip):
    """
    Validate whether the given IP address is a valid public IP.
    """
    try:
        ip_obj = ipaddress.ip_address(ip)

        if ip_obj.is_private:
            return False, "[!] Private IP Address detected."
        if ip_obj.is_loopback:
            return False, "[!] Loopback Address detected."
        if ip_obj.is_multicast:
            return False, "[!] Multicast Address detected."
        if ip_obj.is_reserved:
            return False, "[!] Reserved Address detected."
        if ip_obj.is_unspecified:
            return False, "[!] Unspecified Address detected."

        return True, "Valid Public IP"

    except ValueError:
        return False, "[!] Invalid IP Address format."


# ============================================================
# AUTO DETECT MY PUBLIC IP
# ============================================================

def get_my_public_ip():
    """
    Automatically detect the user's public IP address.
    """
    try:
        response = requests.get("https://api.ipify.org?format=json", timeout=5)
        response.raise_for_status()
        return response.json()["ip"]

    except requests.exceptions.RequestException as error:
        print("\n[ERROR] Unable to detect your Public IP.")
        print(f"Details: {error}")
        return None


# ============================================================
# REVERSE DNS LOOKUP
# ============================================================

def reverse_dns(ip):
    """
    Perform Reverse DNS Lookup.
    """
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except socket.herror:
        return "No PTR Record Found"
    except Exception:
        return "N/A"


# ============================================================
# CALCULATE RISK SCORE
# ============================================================

def calculate_risk(data):
    """
    Calculate a basic risk score based on IP information.
    """
    score = 0

    if data.get("is_proxy") is True:
        score += 40

    usage = str(data.get("usage_type", "")).lower()

    if "data center" in usage:
        score += 30
    if "hosting" in usage:
        score += 20
    if data.get("asn"):
        score += 10

    if score >= 70:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return score, level


# ============================================================
# GET IP INFORMATION FROM IP2LOCATION
# ============================================================

def get_ip_info(ip):
    """
    Retrieve IP information using IP2Location API.
    """
    url = "https://api.ip2location.io/"
    params = {
        "key": API_KEY,
        "ip": ip
    }

    try:
        start_time = time.time()
        response = requests.get(url, params=params, timeout=10)
        response.raise_for_status()
        end_time = time.time()

        data = response.json()

        # Response Time
        data["response_time"] = round(end_time - start_time, 3)

        # Reverse DNS
        data["hostname"] = reverse_dns(ip)

        # Risk Score
        risk_score, risk_level = calculate_risk(data)
        data["risk_score"] = risk_score
        data["risk_level"] = risk_level

        return data

    except requests.exceptions.RequestException as error:
        print("\n[ERROR] Unable to retrieve IP information.")
        print(f"Details: {error}")
        return None


# ============================================================
# DOMAIN WHOIS LOOKUP (WHOISXML API)
# ============================================================

def get_domain_info(domain):
    """
    Retrieve Domain WHOIS information using WHOISXML API with robust error handling.
    """
    url = "https://www.whoisxmlapi.com/whoisserver/WhoisService"
    params = {
        "apiKey": WHOIS_API_KEY,
        "domainName": domain,
        "outputFormat": "JSON"
    }

    try:
        start_time = time.time()
        response = requests.get(url, params=params, timeout=15)
        response.raise_for_status()
        end_time = time.time()

        data = response.json()

        # Check for explicit API error messages in the JSON payload
        if "ErrorMessage" in data:
            error_msg = data["ErrorMessage"].get("msg", "Unknown API Error")
            error_code = data["ErrorMessage"].get("errorCode", "N/A")
            print(f"\n[API ERROR] WhoisXML API returned an error ({error_code}): {error_msg}")
            return None

        # Check if WhoisRecord itself contains a dataError
        if "WhoisRecord" in data and "dataError" in data["WhoisRecord"]:
            print(f"\n[DATA ERROR] {data['WhoisRecord']['dataError']}")
            return None

        data["response_time"] = round(end_time - start_time, 3)
        return data

    except requests.exceptions.RequestException as error:
        print("\n[ERROR] Unable to retrieve Domain WHOIS information.")
        print(f"Details: {error}")
        return None


# ============================================================
# DOMAIN REPUTATION LOOKUP (WHOISXML API v2)
# ============================================================

def get_domain_reputation(domain, mode="fast"):
    """
    Retrieve Domain Reputation Score using WhoisXML Domain Reputation API (v2).
    Mode can be 'fast' (1 credit) or 'full' (3 credits).
    """
    url = "https://domain-reputation.whoisxmlapi.com/api/v2"
    params = {
        "apiKey": WHOIS_API_KEY,
        "domainName": domain,
        "mode": mode,
        "outputFormat": "JSON"
    }

    try:
        start_time = time.time()
        response = requests.get(url, params=params, timeout=15)
        response.raise_for_status()
        end_time = time.time()

        data = response.json()

        # Check for API error messages
        if "ErrorMessage" in data:
            error_msg = data["ErrorMessage"].get("msg", "Unknown API Error")
            error_code = data["ErrorMessage"].get("errorCode", "N/A")
            print(f"\n[API ERROR] WhoisXML API returned an error ({error_code}): {error_msg}")
            return None

        data["response_time"] = round(end_time - start_time, 3)
        return data

    except requests.exceptions.RequestException as error:
        print("\n[ERROR] Unable to retrieve Domain Reputation information.")
        print(f"Details: {error}")
        return None


# ============================================================
# DISPLAY IP INTELLIGENCE REPORT
# ============================================================

def display_ip_result(data):
    """
    Display IP Intelligence Report.
    """
    print("\n")
    print("=" * 65)
    print("            IP INTELLIGENCE REPORT")
    print("=" * 65)

    print(f"IP Address        : {data.get('ip', 'N/A')}")
    print(f"Hostname          : {data.get('hostname', 'N/A')}")

    print("\nLOCATION")
    print("-" * 65)
    print(f"Country           : {data.get('country_name', 'N/A')}")
    print(f"Country Code      : {data.get('country_code', 'N/A')}")
    print(f"Region            : {data.get('region_name', 'N/A')}")
    print(f"City              : {data.get('city_name', 'N/A')}")
    print(f"ZIP Code          : {data.get('zip_code', 'N/A')}")

    print("\nCOORDINATES")
    print("-" * 65)
    print(f"Latitude          : {data.get('latitude', 'N/A')}")
    print(f"Longitude         : {data.get('longitude', 'N/A')}")
    print(f"Time Zone         : {data.get('time_zone', 'N/A')}")

    print("\nNETWORK")
    print("-" * 65)
    print(f"ASN               : AS{data.get('asn', 'N/A')}")
    print(f"AS Name           : {data.get('as', 'N/A')}")
    print(f"ISP               : {data.get('isp', 'N/A')}")
    print(f"Usage Type        : {data.get('usage_type', 'N/A')}")

    print("\nSECURITY")
    print("-" * 65)
    print(f"Proxy             : {data.get('is_proxy', 'N/A')}")
    print(f"Risk Score        : {data.get('risk_score', 'N/A')}/100")
    print(f"Risk Level        : {data.get('risk_level', 'N/A')}")

    print("\nPERFORMANCE")
    print("-" * 65)
    print(f"Response Time     : {data.get('response_time', 'N/A')} sec")
    print("\nGenerated Time    :", datetime.now().strftime("%d-%m-%Y %H:%M:%S"))
    print("=" * 65)


# ============================================================
# DISPLAY DOMAIN INTELLIGENCE REPORT
# ============================================================

def display_domain_result(data):
    """
    Display Domain WHOIS Information safely without NoneType crashes.
    """
    if data is None or "WhoisRecord" not in data:
        print("\nNo Valid Domain Information Available.")
        return

    # Safe fallback if 'WhoisRecord' is returned as null (None)
    record = data.get("WhoisRecord") or {}

    print("\n")
    print("=" * 65)
    print("          DOMAIN INTELLIGENCE REPORT")
    print("=" * 65)

    print(f"Domain Name       : {record.get('domainName', 'N/A')}")
    print(f"Registrar         : {record.get('registrarName', 'N/A')}")
    print(f"Created Date      : {record.get('createdDate', 'N/A')}")
    print(f"Updated Date      : {record.get('updatedDate', 'N/A')}")
    print(f"Expiry Date       : {record.get('expiresDate', 'N/A')}")

    # Safe fallback if 'registrant' is returned as null (None)
    registrant = record.get("registrant") or {}

    print("\nREGISTRANT")
    print("-" * 65)
    print(f"Organization      : {registrant.get('organization', 'N/A')}")
    print(f"Country           : {registrant.get('country', 'N/A')}")
    print(f"State             : {registrant.get('state', 'N/A')}")
    print(f"City              : {registrant.get('city', 'N/A')}")

    print("\nNAME SERVERS")
    print("-" * 65)
    name_servers_obj = record.get("nameServers") or {}
    name_servers = name_servers_obj.get("hostNames") or []

    if name_servers:
        for server in name_servers:
            print(server)
    else:
        print("N/A")

    print("\nSTATUS")
    print("-" * 65)
    status = record.get("status") or "N/A"

    if isinstance(status, list):
        for item in status:
            print(item)
    else:
        print(status)

    print("\nGenerated Time    :", datetime.now().strftime("%d-%m-%Y %H:%M:%S"))
    print("=" * 65)


# ============================================================
# DISPLAY DOMAIN REPUTATION REPORT
# ============================================================

def display_domain_reputation_result(data):
    """
    Display Domain Reputation Information safely without NoneType crashes.
    """
    if data is None:
        print("\nNo Valid Domain Reputation Information Available.")
        return

    print("\n")
    print("=" * 65)
    print("         DOMAIN REPUTATION REPORT (WhoisXML)")
    print("=" * 65)

    print(f"Domain Name       : {data.get('domainName', 'N/A')}")
    print(f"Reputation Score  : {data.get('reputationScore', 'N/A')} / 100")
    print(f"Scan Mode         : {data.get('mode', 'N/A')}")

    print("\nINFRASTRUCTURE & SECURITY TESTS")
    print("-" * 65)
    
    # Extract test results safely
    test_results = data.get("testResults") or []
    
    if test_results:
        for test in test_results:
            test_name = test.get("test", "Unknown Test")
            test_code = test.get("testCode", "N/A")
            warning = test.get("warning", False)
            status_symbol = "[!] WARNING" if warning else "[✓] PASS"
            print(f"{status_symbol}  : {test_name} (Code: {test_code})")
    else:
        print("No specific test details returned.")

    print("\nPERFORMANCE")
    print("-" * 65)
    print(f"Response Time     : {data.get('response_time', 'N/A')} sec")
    print("\nGenerated Time    :", datetime.now().strftime("%d-%m-%Y %H:%M:%S"))
    print("=" * 65)


# ============================================================
# SAVE TXT REPORT
# ============================================================

def save_txt_report(report_type, data):
    if report_type == "IP":
        filename = "ip_report.txt"
    elif report_type == "DOMAIN":
        filename = "domain_report.txt"
    else:
        filename = "domain_reputation_report.txt"

    try:
        with open(filename, "a", encoding="utf-8") as file:
            file.write("\n" + "=" * 70 + "\n")
            file.write(f"{report_type} INTELLIGENCE REPORT\n")
            file.write("=" * 70 + "\n")
            file.write(f"Generated Time : {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}\n\n")
            file.write(json.dumps(data, indent=4))
            file.write("\n\n")

        print(f"\n[✓] TXT Report Saved  : {filename}")
    except Exception as e:
        print(f"\n[ERROR] Failed to save TXT report: {e}")


# ============================================================
# SAVE JSON REPORT
# ============================================================

def save_json_report(report_type, data):
    if report_type == "IP":
        filename = "ip_report.json"
    elif report_type == "DOMAIN":
        filename = "domain_report.json"
    else:
        filename = "domain_reputation_report.json"

    reports = []

    if os.path.exists(filename):
        try:
            with open(filename, "r", encoding="utf-8") as file:
                reports = json.load(file)
        except Exception:
            reports = []

    report = {
        "generated_time": datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        "report_type": report_type,
        "data": data
    }

    reports.append(report)

    try:
        with open(filename, "w", encoding="utf-8") as file:
            json.dump(reports, file, indent=4)
        print(f"[✓] JSON Report Saved : {filename}")
    except Exception as e:
        print(f"[ERROR] Failed to save JSON report: {e}")


# ============================================================
# SAVE ALL REPORTS
# ============================================================

def save_reports(report_type, data):
    save_txt_report(report_type, data)
    save_json_report(report_type, data)


# ============================================================
# MAIN PROGRAM
# ============================================================

def main():
    while True:
        print("\n" + "=" * 70)
        print("        ADVANCED CYBER INTELLIGENCE TOOLKIT")
        print("=" * 70)
        print("1. Detect My Public IP")
        print("2. Analyze Any Public IP")
        print("3. Domain WHOIS Lookup")
        print("4. Domain Reputation Check (WhoisXML)")
        print("5. Reverse DNS Lookup")
        print("6. Exit")

        choice = input("\nChoose Option : ").strip()

        # Option 1: Detect My IP
        if choice == "1":
            ip = get_my_public_ip()
            if not ip:
                continue
            print(f"\nDetected Public IP : {ip}")
            
            valid, message = validate_ip(ip)
            if not valid:
                print(message)
                continue

            data = get_ip_info(ip)
            if data:
                display_ip_result(data)
                save_reports("IP", data)

        # Option 2: Analyze Any Public IP
        elif choice == "2":
            ip = input("\nEnter Public IP Address : ").strip()
            valid, message = validate_ip(ip)
            if not valid:
                print(message)
                continue

            data = get_ip_info(ip)
            if data:
                display_ip_result(data)
                save_reports("IP", data)

        # Option 3: Domain WHOIS Lookup
        elif choice == "3":
            domain = input("\nEnter Domain Name : ").strip()
            if not domain:
                print("\n[!] Please enter a valid domain name.")
                continue

            domain_data = get_domain_info(domain)
            if domain_data:
                display_domain_result(domain_data)
                save_reports("DOMAIN", domain_data)

        # Option 4: Domain Reputation Check
        elif choice == "4":
            domain = input("\nEnter Domain Name : ").strip()
            if not domain:
                print("\n[!] Please enter a valid domain name.")
                continue

            # Defaults to 'fast' mode (1 credit) to preserve account balance
            rep_data = get_domain_reputation(domain, mode="fast")
            if rep_data:
                display_domain_reputation_result(rep_data)
                save_reports("DOMAIN_REPUTATION", rep_data)

        # Option 5: Reverse DNS Lookup
        elif choice == "5":
            ip = input("\nEnter IP Address : ").strip()
            hostname = reverse_dns(ip)
            print("\n" + "=" * 60)
            print("REVERSE DNS LOOKUP")
            print("=" * 60)
            print(f"IP Address : {ip}")
            print(f"Hostname   : {hostname}")
            print("=" * 60)

        # Option 6: Exit
        elif choice == "6":
            print("\nThank You For Using Advanced Cyber Intelligence Toolkit.")
            break

        else:
            print("\n[!] Invalid Option. Please Try Again.")


# ============================================================
# START PROGRAM
# ============================================================

if __name__ == "__main__":
    main()
