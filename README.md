# Threat Intelligence Platform

A web-based Threat Intelligence Platform designed to analyze and correlate Indicators of Compromise (IOCs) such as IP addresses, domains, and URLs using external threat intelligence APIs.

The platform enables analysts to quickly investigate suspicious indicators and gather reputation data from multiple intelligence sources through a simple web dashboard.

---

## Features

* IOC lookup for IP addresses, domains, and URLs
* Integration with external threat intelligence APIs
* Real-time threat reputation analysis
* Web-based dashboard for easy investigation
* API-based data retrieval and visualization
* Lightweight and easy to deploy

---

## Tech Stack

* **Backend:** Python (Flask)
* **Frontend:** HTML, CSS, JavaScript
* **Threat Intelligence APIs:** AbuseIPDB, AlienVault OTX
* **Environment Management:** `.env`
* **Version Control:** Git & GitHub

---

## Project Structure

```
Threat-Intelligence-Platform
│
├── app.py                # Main Flask application
├── requirements.txt      # Python dependencies
├── .env                  # API keys and environment variables
│
├── templates/            # HTML templates for dashboard
│
├── static/               # CSS, JS, and frontend assets
│
├── saved_analyses/       # Stored investigation results
│
└── analysis_stats.json   # Analysis statistics
```

---

## Installation

1. Clone the repository

```
git clone https://github.com/HarshSingh512/Threat-Intelligence-Platform.git
cd Threat-Intelligence-Platform
```

2. Create a virtual environment

```
python -m venv venv
```

3. Activate the environment

Windows:

```
venv\Scripts\activate
```

Linux / Mac:

```
source venv/bin/activate
```

4. Install dependencies

```
pip install -r requirements.txt
```

5. Configure API keys

Create a `.env` file and add your API keys:

```
ABUSEIPDB_API_KEY=your_api_key_here
OTX_API_KEY=your_api_key_here
```

---

## Running the Application

Start the Flask server:

```
python app.py
```

Open your browser and navigate to:

```
http://127.0.0.1:5000
```

---

## Use Case

This platform can assist SOC analysts and security researchers in:

* Investigating suspicious IPs or domains
* Quickly retrieving threat intelligence data
* Enriching alerts during incident analysis
* Performing IOC reputation checks

---

## Future Improvements

* VirusTotal API integration
* Threat score correlation engine
* IOC history tracking
* Export investigation reports (PDF/JSON)
* Dashboard analytics and visualizations

---

## Author

Harsh Singh
SOC Analyst | Cybersecurity Enthusiast
