import os
import json
import hashlib
import requests
import re
import ipaddress
import socket
from datetime import datetime
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY')

UPLOAD_FOLDER = 'uploads'
STATS_FILE = 'analysis_stats.json'

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Load API keys from the .env file
VT_API_KEY = os.environ.get('VT_API_KEY')
ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY')
OTX_API_KEY = os.environ.get('OTX_API_KEY')

# File upload configurations
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'exe', 'dll', 'zip', 'rar', 'doc', 'docx', 'bat', 'scr', 'com', 'pif'}
MAX_FILE_SIZE = 32 * 1024 * 1024  # 32MB limit for VirusTotal

def check_api_keys():
    """Checks if all required API keys are configured."""
    return VT_API_KEY and ABUSEIPDB_API_KEY and OTX_API_KEY

def load_stats():
    """Loads analysis statistics from a JSON file."""
    if os.path.exists(STATS_FILE):
        with open(STATS_FILE, 'r') as f:
            try:
                return json.load(f)
            except json.JSONDecodeError:
                return {}
    return {"total_analyses": 0, "ip_analyses": 0, "hash_analyses": 0, "domain_analyses": 0}

def save_stats(stats):
    """Saves analysis statistics to a JSON file."""
    with open(STATS_FILE, 'w') as f:
        json.dump(stats, f, indent=2)

def increment_stats(indicator_type):
    """Increments the total and type-specific analysis counts."""
    stats = load_stats()
    stats["total_analyses"] = stats.get("total_analyses", 0) + 1
    
    if indicator_type == 'ip':
        stats["ip_analyses"] = stats.get("ip_analyses", 0) + 1
    elif indicator_type == 'domain':
        stats["domain_analyses"] = stats.get("domain_analyses", 0) + 1
    elif indicator_type == 'hash':
        stats["hash_analyses"] = stats.get("hash_analyses", 0) + 1
    
    save_stats(stats)

def get_indicator_type(indicator):
    """Determines the type of indicator (IP, Domain, Hash)."""
    # IPv4 validation
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", indicator):
        try:
            ipaddress.ip_address(indicator)
            return 'ip'
        except ValueError:
            pass
    
    # IPv6 validation
    try:
        ipaddress.IPv6Address(indicator)
        return 'ip'
    except ValueError:
        pass
    
    # Hash validation - check for various hash types
    if re.match(r"^[a-fA-F0-9]{32,128}$", indicator):
        return 'hash'
    
    # Domain validation
    if re.match(r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$", indicator):
        return 'domain'
    
    return 'unknown'

def allowed_file(filename):
    """Check if the uploaded file has an allowed extension."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def calculate_file_hash(file_path):
    """Calculate SHA256 hash of the uploaded file."""
    hash_sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_sha256.update(chunk)
    return hash_sha256.hexdigest()

def upload_file_to_virustotal(file_path):
    """Upload file to VirusTotal for analysis."""
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        with open(file_path, 'rb') as f:
            files = {"file": f}
            response = requests.post(url, headers=headers, files=files, timeout=60)
            response.raise_for_status()
            
        data = response.json()
        return data.get("data", {}).get("id")  # Returns the analysis ID
        
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 413:
            return {"error": "File too large for VirusTotal upload (max 32MB)"}
        return {"error": f"VirusTotal upload error: {e}"}
    except requests.RequestException as e:
        return {"error": f"VirusTotal upload error: {e}"}

def save_analysis_to_file(analysis_data, filename):
    """Save analysis results to both JSON and TXT for future reference."""
    analysis_dir = "saved_analyses"
    if not os.path.exists(analysis_dir):
        os.makedirs(analysis_dir)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_filename = secure_filename(filename)

    # JSON version (for structured storage)
    json_filename = f"{safe_filename}_{timestamp}_analysis.json"
    json_path = os.path.join(analysis_dir, json_filename)

    # TXT version (for readable report)
    txt_filename = f"{safe_filename}_{timestamp}_analysis.txt"
    txt_path = os.path.join(analysis_dir, txt_filename)

    try:
        # Save JSON version
        with open(json_path, 'w') as f_json:
            json.dump(analysis_data, f_json, indent=2, default=str)

        # Save TXT version (human-readable summary)
        with open(txt_path, 'w', encoding='utf-8') as f_txt:
            f_txt.write("=== HITACHI SYSTEMS - THREAT INTELLIGENCE ANALYSIS REPORT ===\n")
            f_txt.write(f"Generated on: {datetime.now().isoformat()}\n")
            f_txt.write(f"File: {filename}\n\n")

            def write_section(title, data):
                f_txt.write(f"\n--- {title.upper()} ---\n")
                if isinstance(data, dict):
                    for key, val in data.items():
                        f_txt.write(f"{key}: {val}\n")
                elif isinstance(data, list):
                    for item in data:
                        f_txt.write(f"- {item}\n")
                else:
                    f_txt.write(str(data) + "\n")

            # Flatten and write major sections
            for section, content in analysis_data.items():
                write_section(section, content)

            f_txt.write("\n=============================================================\n")

        return txt_path  # return TXT path as primary
    except Exception as e:
        print(f"Error saving analysis: {e}")
        return None

# --- API Parsing and Fetching Functions ---
def parse_vt_ip_report(vt_json):
    """Parses a VirusTotal IP JSON report to extract only flagged vendors."""
    try:
        results = vt_json["data"]["attributes"]["last_analysis_results"]
        flagged_vendors = []
        
        for vendor, details in results.items():
            if details["category"] in ["malicious", "suspicious"]:
                flagged_vendors.append({
                    "vendor": vendor,
                    "engine": details["engine_name"],
                    "category": details["category"],
                    "result": details["result"]
                })
        
        return {
            "malicious_count": len(flagged_vendors),
            "vendors": flagged_vendors,
            "as_owner": vt_json["data"]["attributes"].get("as_owner"),
            "country": vt_json["data"]["attributes"].get("country")
        }
    except (KeyError, TypeError):
        return {"error": "Invalid VirusTotal report format or no data."}

def parse_vt_hash_report(vt_json):
    """Parses a VirusTotal hash JSON report."""
    try:
        results = vt_json["data"]["attributes"]["last_analysis_results"]
        flagged_vendors = []
        
        for vendor, details in results.items():
            if details["category"] in ["malicious", "suspicious"]:
                flagged_vendors.append({
                    "vendor": vendor,
                    "engine": details["engine_name"],
                    "category": details["category"],
                    "result": details["result"]
                })
        
        return {
            "malicious_count": len(flagged_vendors),
            "vendors": flagged_vendors,
            "file_type": vt_json["data"]["attributes"].get("type_description"),
            "file_size": vt_json["data"]["attributes"].get("size")
        }
    except (KeyError, TypeError):
        return {"error": "Invalid VirusTotal report format or no data."}

def parse_vt_domain_report(vt_json):
    """Parses a VirusTotal domain JSON report."""
    try:
        results = vt_json["data"]["attributes"]["last_analysis_results"]
        flagged_vendors = []
        
        for vendor, details in results.items():
            if details["category"] in ["malicious", "suspicious"]:
                flagged_vendors.append({
                    "vendor": vendor,
                    "engine": details["engine_name"],
                    "category": details["category"],
                    "result": details["result"]
                })
        
        return {
            "malicious_count": len(flagged_vendors),
            "vendors": flagged_vendors,
            "whois": vt_json["data"]["attributes"].get("whois")
        }
    except (KeyError, TypeError):
        return {"error": "Invalid VirusTotal report format or no data."}

def get_virustotal_report(indicator, type):
    """Fetches and parses a VirusTotal report for IP, domain, or hash."""
    if type == 'ip':
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
        parser = parse_vt_ip_report
    elif type == 'domain':
        url = f"https://www.virustotal.com/api/v3/domains/{indicator}"
        parser = parse_vt_domain_report
    elif type == 'hash':
        url = f"https://www.virustotal.com/api/v3/files/{indicator}"
        parser = parse_vt_hash_report
    else:
        return {"error": "Unsupported indicator type for VirusTotal."}
    
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()
        return parser(data)
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 404:
            return {"error": f"VirusTotal report not found for this {type}."}
        return {"error": f"VirusTotal API Error: {e}"}
    except requests.RequestException as e:
        return {"error": f"VirusTotal API Error: {e}"}

def get_abuseipdb_report(ip):
    """Fetches and parses an AbuseIPDB report."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": True}
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        data = response.json().get("data", {})
        
        return {
            "confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "last_reported": data.get("lastReportedAt"),
            "ip_version": data.get("ipVersion"),
            "is_public": data.get("isPublic"),
            "is_tor": data.get("isTor"),
            "is_whitelisted": data.get("isWhitelisted"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "num_distinct_users": data.get("numDistinctUsers"),
            "hostnames": data.get("hostnames")
        }
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 429:
            return {"error": "AbuseIPDB rate limit exceeded."}
        return {"error": f"AbuseIPDB API Error: {e}"}
    except requests.RequestException as e:
        return {"error": f"AbuseIPDB API Error: {e}"}

def get_otx_report(indicator, indicator_type):
    """Fetch and parse an AlienVault OTX report for IP, domain, or hash."""
    if indicator_type == 'ip':
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{indicator}/general"
    elif indicator_type == 'domain':
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{indicator}/general"
    elif indicator_type == 'hash':
        url = f"https://otx.alienvault.com/api/v1/indicators/file/{indicator}/general"
    else:
        return {"error": "Unsupported indicator type for OTX."}
    
    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        response.raise_for_status()
        data = response.json()
        
        return {
            "pulses": data.get("pulse_info", {}).get("count", 0),
            "asn": data.get("asn", "N/A"),
            "city": data.get("city", "N/A"),
            "reputation": data.get("reputation", "N/A")
        }
    except requests.exceptions.Timeout:
        return {"error": "OTX API request timed out."}
    except requests.exceptions.HTTPError as e:
        if e.response is not None and e.response.status_code == 404:
            return {"error": f"OTX report not found for this {indicator_type}."}
        return {"error": f"OTX API HTTP Error: {e}"}
    except requests.RequestException as e:
        return {"error": f"OTX API Request Error: {e}"}

def get_ip_geolocation(ip):
    """Fetches and parses IP geolocation data from ip-api.com."""
    try:
        response = requests.get(f'http://ip-api.com/json/{ip}', timeout=5)
        response.raise_for_status()
        data = response.json()
        
        if data.get("status") == "success":
            return {
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "zip": data.get("zip"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "timezone": data.get("timezone"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as_info": data.get("as")
            }
        else:
            return {"error": data.get("message", "Geolocation lookup failed.")}
    except requests.RequestException as e:
        return {"error": f"Geolocation API Error: {e}"}

# --- Flask Routes ---
@app.route('/')
def index():
    if not check_api_keys():
        return "Error: One or more API keys are not configured. Check your .env file.", 500
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    """Unified API endpoint to analyze IP, domain, or file hash."""
    indicator = request.json.get('indicator', '').strip()
    
    if not indicator:
        return jsonify({"error": "No indicator provided."}), 400
    
    indicator_type = get_indicator_type(indicator)
    
    if indicator_type == 'unknown':
        return jsonify({"error": "Invalid indicator type. Please provide a valid IP, domain, or hash."}), 400
    
    increment_stats(indicator_type)
    
    results = {}
    
    if indicator_type == 'ip':
        results = {
            "type": "ip",
            "virustotal": get_virustotal_report(indicator, 'ip'),
            "abuseipdb": get_abuseipdb_report(indicator),
            "otx": get_otx_report(indicator, 'ip'),
            "geolocation": get_ip_geolocation(indicator)
        }
    elif indicator_type == 'domain':
        results = {
            "type": "domain",
            "virustotal": get_virustotal_report(indicator, 'domain'),
            "otx": get_otx_report(indicator, 'domain')
        }
    elif indicator_type == 'hash':
        results = {
            "type": "hash",
            "virustotal": get_virustotal_report(indicator, 'hash'),
            "otx": get_otx_report(indicator, 'hash')
        }
    
    return jsonify(results)

@app.route('/upload_file', methods=['POST'])
def upload_file():
    """Handle file upload and analysis."""
    if 'file' not in request.files:
        return jsonify({"error": "No file selected"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400
    
    if not allowed_file(file.filename):
        return jsonify({"error": "File type not allowed"}), 400
    
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        unique_filename = f"{timestamp}_{filename}"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        
        try:
            # Save uploaded file
            file.save(file_path)
            
            # Check file size
            file_size = os.path.getsize(file_path)
            if file_size > MAX_FILE_SIZE:
                os.remove(file_path)  # Clean up
                return jsonify({"error": "File too large (max 32MB)"}), 400
            
            # Calculate file hash
            file_hash = calculate_file_hash(file_path)
            
            # Upload to VirusTotal
            vt_response = upload_file_to_virustotal(file_path)
            
            if isinstance(vt_response, dict) and "error" in vt_response:
                os.remove(file_path)  # Clean up on error
                return jsonify(vt_response), 400
            
            # Wait a moment then get the analysis
            import time
            time.sleep(5)  # Wait for VirusTotal to process
            
            # Get analysis results using the file hash
            analysis_results = get_virustotal_report(file_hash, 'hash')
            
            # Prepare complete analysis data
            complete_analysis = {
                "filename": filename,
                "file_hash": file_hash,
                "file_size": file_size,
                "upload_timestamp": datetime.now().isoformat(),
                "vt_analysis_id": vt_response,
                "analysis_results": analysis_results,
                "type": "file_upload"
            }
            
            # Save analysis for future reference
            saved_path = save_analysis_to_file(complete_analysis, filename)
            if saved_path:
                complete_analysis["saved_analysis_path"] = saved_path
            
            # Increment stats
            increment_stats('hash')
            
            # Clean up uploaded file after analysis
            try:
                os.remove(file_path)
            except:
                pass  # Don't fail if cleanup fails
            
            return jsonify({
                "type": "file_upload",
                "filename": filename,
                "file_hash": file_hash,
                "file_size": file_size,
                "virustotal": analysis_results,
                "otx": get_otx_report(file_hash, 'hash'),
                "analysis_saved": saved_path is not None
            })
            
        except Exception as e:
            # Clean up on any error
            if os.path.exists(file_path):
                os.remove(file_path)
            return jsonify({"error": f"File processing error: {str(e)}"}), 500

@app.route('/saved_analyses')
def get_saved_analyses():
    """Return list of saved analysis files."""
    analysis_dir = "saved_analyses"
    if not os.path.exists(analysis_dir):
        return jsonify([])
    
    analyses = []
    for filename in os.listdir(analysis_dir):
        if filename.endswith('_analysis.json'):
            file_path = os.path.join(analysis_dir, filename)
            try:
                with open(file_path, 'r') as f:
                    data = json.load(f)
                    analyses.append({
                        "filename": filename,
                        "original_file": data.get("filename"),
                        "timestamp": data.get("upload_timestamp"),
                        "file_hash": data.get("file_hash")
                    })
            except:
                continue
    
    return jsonify(sorted(analyses, key=lambda x: x['timestamp'], reverse=True))

@app.route('/stats')
def get_stats():
    """Returns the current analysis statistics."""
    stats = load_stats()
    return jsonify(stats)

if __name__ == '__main__':
    app.run(debug=True)