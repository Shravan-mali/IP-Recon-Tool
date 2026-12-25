# IP Recon Tool (v5.2)

A menu-driven Python 3 command-line toolkit for quick public IP lookups, ASN mapping, Reverse DNS, Domain WHOIS, and Domain Reputation checks — built on Kali Linux and works across Python 3 environments.

## Features

- **Auto-detect public IP** via `api.ipify.org`
- **Public IP validation** using Python's `ipaddress` module (blocks private, loopback, multicast, reserved, and unspecified addresses)
- **IP Intelligence & ASN Mapping** via [IP2Location](https://www.ip2location.io/) (location, coordinates, time zone, ASN, AS name, ISP, usage type, proxy flag, response time)
- **Domain WHOIS Lookup** via [WhoisXML API](https://whoisxmlapi.com/) (registrar, dates, registrant, name servers, status)
- **Domain Reputation Check** via WhoisXML API v2 (defaults to `fast` mode to conserve API credits, prints `PASS` / `WARNING` checks)
- **Reverse DNS Lookup** via `socket.gethostbyaddr`
- **Basic Risk Scoring** (`0–100`, `LOW` / `MEDIUM` / `HIGH`) based on proxy, data center, hosting, and ASN signals
- **Auto-saved reports** in both `.txt` and `.json` formats (null-safe)

## Project Structure

```text
ip-recon-tool/
├── ip_recon_tool.py      # Main CLI toolkit (v5.2)
├── config.example.py     # Safe template for API keys
├── requirements.txt      # Python dependencies
├── .gitignore            # Keeps config.py, reports & cache out of Git
└── README.md
```

## Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/Shravan-mali/IP-Recon-Tool.git
   cd IP-Recon-Tool
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Configure your API keys locally (do **not** commit `config.py`):
   ```bash
   cp config.example.py config.py
   ```
   Open `config.py` and replace the placeholder values with your own keys from IP2Location and WhoisXML.

4. Run the toolkit:
   ```bash
   python3 ip_recon_tool.py
   ```

## Menu Options

```text
1. Detect My Public IP
2. Analyze Any Public IP
3. Domain WHOIS Lookup
4. Domain Reputation Check (WhoisXML)
5. Reverse DNS Lookup
6. Exit
```

## Sample Output (`1.1.1.1`)

```text
IP Address        : 1.1.1.1
Hostname          : one.one.one.one
Country           : Australia (AU)
Region / City     : Queensland / South Brisbane
ASN               : AS13335
AS Name           : CloudFlare Inc
Proxy             : False
Risk Score        : 10/100 (LOW)
Response Time     : 0.51 sec

[✓] TXT Report Saved  : ip_report.txt
[✓] JSON Report Saved : ip_report.json
```

## Security Notes

- `config.py`, `.env`, `__pycache__/`, `*.pyc`, and generated `*_report.txt` / `*_report.json` files are excluded via `.gitignore`.
- Never commit API keys, compiled `.pyc` files, or personal IP lookup logs to a public repository.
- If a key is ever pushed or shared by mistake, rotate/regenerate it immediately in your API provider dashboard.

## Disclaimer

This tool is built for educational purposes, networking practice, and authorized defensive security checks only.

## Author

**Shravan Mali** — [GitHub](https://github.com/Shravan-mali) · [LinkedIn](https://www.linkedin.com/in/shravan-mali-suresh-kumar-57a07537a/)
