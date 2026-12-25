
# Advanced Cyber Intelligence Toolkit

**Language:** Python 3  
**Platform:** Kali Linux / Linux / Windows / macOS (Python-compatible systems)

A command-line toolkit for gathering basic public IP and domain intelligence. It combines IP geolocation, reverse DNS, domain WHOIS data, domain reputation checks, risk scoring, and JSON/TXT report generation.

## Features

- Automatically detect your public IP address.
- Analyze a manually entered public IP address.
- Validate IP addresses and reject private, loopback, multicast, reserved, and unspecified addresses.
- Retrieve IP geolocation and network information using the IP2Location API.
- Perform reverse DNS (PTR) lookups.
- Retrieve domain registration information using the WhoisXML WHOIS API.
- Check domain reputation using the WhoisXML Domain Reputation API v2.
- Calculate a basic IP risk score and classify it as `LOW`, `MEDIUM`, or `HIGH`.
- Display IP, WHOIS, and domain reputation reports in the terminal.
- Save reports in JSON and TXT formats.
- Handle common HTTP/API errors and missing response fields.

## Requirements

- Python 3.8 or later
- Internet connection
- An **IP2Location.io API** key
- Access to the **IPify API** (used to detect your public IP address; no API key is required for the endpoint used by this project)

## Installation

1. Clone or download this project.

   ```bash
   git clone <YOUR_REPOSITORY_URL>
   cd <PROJECT_DIRECTORY>
   ```

2. (Recommended) Create and activate a virtual environment.

   **Linux / Kali Linux / macOS**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

   **Windows PowerShell**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

3. Install the Python dependency.

   ```bash
   pip install requests
   ```

## API Configuration

The program imports `API_KEY` from a separate `config.py` file. Create `config.py` in the same directory as `1Shravan.py`:

```python
API_KEY = "YOUR_IP2LOCATION_API_KEY"
```

The project uses two APIs:

1. **IP2Location.io API** — retrieves IP geolocation and network information. Add your IP2Location API key to `config.py`.
2. **IPify API** — detects your current public IP address using `https://api.ipify.org?format=json`. The endpoint used in this project does not require an API key.

No WhoisXML API key is required for the two-API setup described here.

Replace the placeholder values with your own API keys.

**Security:** Do not commit `config.py` or real API keys to a public repository. Add the following entries to `.gitignore`:

```gitignore
config.py
__pycache__/
venv/
*.pyc
```

The script uses these two APIs:
- **IP2Location.io API:** `https://api.ip2location.io/`
- **IPify API:** `https://api.ipify.org?format=json`

The source code also contains domain WHOIS and domain reputation lookup functions that call WhoisXML endpoints. Those features require a `WHOIS_API_KEY` in `config.py` if you intend to use them. They are separate from the two APIs listed above.

API access, credits, and response availability depend on the relevant provider account and plan.

## Run the Toolkit

Run the script from the directory containing both `1Shravan.py` and `config.py`:

```bash
python 1Shravan.py
```

On systems where Python 3 uses the `python3` command:

```bash
python3 1Shravan.py
```

## Menu Options

| Option | Operation | Description |
|---|---|---|
| 1 | Detect My Public IP | Detects the current public IP, validates it, retrieves IP intelligence, and saves reports. |
| 2 | Analyze Any Public IP | Accepts a public IP address and retrieves its IP intelligence. |
| 3 | Domain WHOIS Lookup | Retrieves available domain registration and nameserver information. |
| 4 | Domain Reputation Check | Requests a domain reputation report using WhoisXML's `fast` mode. |
| 5 | Reverse DNS Lookup | Looks up the hostname associated with an IP address. |
| 6 | Exit | Closes the toolkit. |

## Risk Score

The current implementation calculates a basic score using the IP information returned by IP2Location:

| Condition | Points |
|---|---:|
| IP is identified as a proxy | +40 |
| Usage type contains `data center` | +30 |
| Usage type contains `hosting` | +20 |
| ASN value is present | +10 |

The resulting level is:

| Score | Risk level |
|---|---|
| 70 or above | HIGH |
| 40–69 | MEDIUM |
| Below 40 | LOW |

This is a simple heuristic implemented by the project. It is not a definitive security verdict or a substitute for a professional threat-intelligence assessment.

## Generated Reports

When an IP or domain intelligence operation succeeds, the toolkit saves both TXT and JSON reports in the current working directory.

| Report type | TXT file | JSON file |
|---|---|---|
| IP intelligence | `ip_report.txt` | `ip_report.json` |
| Domain WHOIS | `domain_report.txt` | `domain_report.json` |
| Domain reputation | `domain_reputation_report.txt` | `domain_reputation_report.json` |

TXT reports are appended to existing files. JSON reports are stored as a list of report entries; new entries are added to the list.

## Project Structure

```text
project/
├── 1Shravan.py
├── config.py          # Create this file locally; do not commit API keys
├── .gitignore
├── ip_report.txt      # Generated when IP reports are saved
├── ip_report.json
├── domain_report.txt  # Generated when WHOIS reports are saved
├── domain_report.json
├── domain_reputation_report.txt
└── domain_reputation_report.json
```

The report files are generated at runtime and do not need to be created manually.

## Troubleshooting

- **Missing `config` module:** Confirm that `config.py` is in the same directory as `1Shravan.py`.
- **Missing API key/import error:** Check that `config.py` defines both `API_KEY` and `WHOIS_API_KEY` exactly.
- **HTTP or connection error:** Check your internet connection and try again. The APIs must be reachable.
- **API error or no data:** Verify the API key, provider account status, available credits, and the domain/IP submitted.
- **No PTR record:** Reverse DNS may not be configured for the IP address; the toolkit reports that no PTR record was found.
- **Invalid IP address:** Options 1 and 2 accept public IP addresses only. Private, loopback, multicast, reserved, and unspecified addresses are rejected.

## Responsible Use

Use this toolkit only for systems, IP addresses, and domains you own or are authorized to investigate. Publicly accessible information should still be handled responsibly. Do not use the tool to harass, disrupt, gain unauthorized access to, or target individuals or systems.

## Limitations

- Results depend on third-party API availability, accuracy, and account limits.
- Geolocation and WHOIS information may be incomplete, outdated, or approximate.
- The risk score is a basic heuristic, not a malware verdict or proof that an IP is malicious.
- The toolkit performs information lookups; it does not exploit vulnerabilities or attempt unauthorized access.
