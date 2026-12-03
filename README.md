# Network Traffic Analyzer with Visualization

Final-year MCA project, Acharya Institute of Technology.

A web-based tool that captures network traffic, learns what is normal for each device, raises
plain-language alerts (traffic spikes, port scans, SYN floods, new devices), shows which websites
are used, and produces reports.

## Run
Needs Windows, Python 3.10+, Npcap (https://npcap.com) and an administrator terminal.

    python -m venv venv
    venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python step10.py

Then open http://127.0.0.1:5000

## Note
Use this tool only on networks you own or have written permission to monitor.