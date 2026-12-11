# databreach_api.py - Complete data breach lookup API
from flask import Flask, request, jsonify
import requests
import json
import time
from datetime import datetime
from functools import wraps

app = Flask(__name__)

@app.after_request
def add_developer_credit(response):
    if response.content_type and "application/json" in response.content_type:
        try:
            data = response.get_json()
            if isinstance(data, dict):
                data["developer"] = "@cyberrax"
                response.set_data(json.dumps(data))
        except Exception:
            pass
    return response


# ============ CONFIGURATION ============
RATE_LIMIT = {}
RATE_LIMIT_PER_MIN = 10

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.remote_addr
        now = time.time()
        
        if ip in RATE_LIMIT:
            if now - RATE_LIMIT[ip] < 60 / RATE_LIMIT_PER_MIN:
                return jsonify({"error": "Rate limit exceeded"}), 429
        
        RATE_LIMIT[ip] = now
        return f(*args, **kwargs)
    return decorated


class DataBreachAPI:
    """Complete DataBreach.com API Wrapper"""
    
    def __init__(self):
        self.base_url = "https://databreach.com/_telefunc"
        self.session = requests.Session()
        
        # Headers from captured request
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 Chrome/147.0.0.0 Mobile Safari/537.36",
            "Content-Type": "text/plain",
            "Accept": "*/*",
            "Origin": "https://databreach.com",
            "Referer": "https://databreach.com/",
            "Sec-Ch-Ua": '"Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147"',
            "Sec-Ch-Ua-Mobile": "?1",
            "Sec-Ch-Ua-Platform": '"Android"',
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty"
        }
        
        # Cache results
        self.cache = {}
        
        # Breach info cache (for labels)
        self.breach_labels = {
            "indiamart.com-2021": "IndiaMART",
            "linkedin.com-2021": "LinkedIn",
            "linkedin.com-2012": "LinkedIn (2012)",
            "cit0day.in-2020": "Cit0day",
            "p-d-l-2019": "PeopleDataLabs",
            "00-combos": "Collection #1-5",
            "anti-public-2016": "Anti Public",
            "exploit-in-2016": "Exploit.In",
            "intelx-whois-2021": "IntelX WHOIS"
        }
    
    def search_email(self, email, breach_id=None):
        """
        Search email in data breaches
        This mimics the exact API call from databreach.com
        """
        
        # Check cache
        if email in self.cache:
            cache_time = self.cache[email].get('cached_at', 0)
            if time.time() - cache_time < 3600:  # 1 hour cache
                return self.cache[email]
        
        # Prepare request payload (exactly from capture)
        payload = {
            "file": "/app/rpc/search.telefunc.ts",
            "name": "public_search",
            "args": [{
                "piis": [{
                    "type": "email",
                    "value": email,
                    "pii_id": f"{int(time.time() * 1000)}"
                }],
                "main_breach_id": breach_id or "!undefined"
            }]
        }
        
        try:
            response = self.session.post(
                self.base_url,
                headers=self.headers,
                json=payload,
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                result = self._parse_response(data, email)
                result["cached_at"] = time.time()
                self.cache[email] = result
                return result
            else:
                return {"error": f"HTTP {response.status_code}", "success": False}
                
        except Exception as e:
            return {"error": str(e), "success": False}
    
    def _parse_response(self, data, email):
        """Parse the API response"""
        
        result = {
            "success": True,
            "email": email,
            "checked_at": datetime.now().isoformat(),
            "total_breaches": 0,
            "breaches": [],
            "summary": {}
        }
        
        if "ret" in data and "results" in data["ret"]:
            breaches = data["ret"]["results"]
            result["total_breaches"] = len(breaches)
            
            for breach in breaches:
                breach_info = {
                    "breach_id": breach.get("breach_id"),
                    "name": breach.get("label") or self.breach_labels.get(breach.get("breach_id"), "Unknown"),
                    "attack_date": breach.get("attack_date"),
                    "upload_date": breach.get("upload_date"),
                    "status": breach.get("status"),
                    "description": breach.get("description_md", "")[:500],  # Truncate for response
                    "data_found": [],
                    "total_records": breach.get("parsed_rows"),
                    "is_sensitive": breach.get("sensitive", False),
                    "is_unverified": breach.get("unverified", False)
                }
                
                # Extract what data was found for this email
                if "found" in breach:
                    for found_item in breach["found"]:
                        data_type = found_item.get("type")
                        if data_type and data_type not in ["pass", "email"]:
                            breach_info["data_found"].append(data_type)
                    breach_info["data_found"] = list(set(breach_info["data_found"]))
                
                # Check if password was exposed
                has_password = any(f.get("type") == "pass" for f in breach.get("found", []))
                breach_info["password_exposed"] = has_password
                
                result["breaches"].append(breach_info)
            
            # Calculate summary
            total_records_affected = sum(b.get("parsed_rows", 0) for b in breaches if b.get("parsed_rows"))
            passwords_exposed = sum(1 for b in breaches if any(f.get("type") == "pass" for f in b.get("found", [])))
            
            result["summary"] = {
                "total_breaches": len(breaches),
                "passwords_exposed_count": passwords_exposed,
                "total_records_affected": total_records_affected,
                "oldest_breach": min((b.get("attack_date") for b in breaches if b.get("attack_date")), default="Unknown"),
                "newest_breach": max((b.get("attack_date") for b in breaches if b.get("attack_date")), default="Unknown")
            }
            
            # Risk assessment
            risk_score = min(100, len(breaches) * 15)
            if passwords_exposed > 0:
                risk_score += 20
            if any(b.get("is_sensitive") for b in breaches):
                risk_score += 15
            
            result["risk_score"] = min(100, risk_score)
            if result["risk_score"] >= 70:
                result["risk_level"] = "CRITICAL"
            elif result["risk_score"] >= 50:
                result["risk_level"] = "HIGH"
            elif result["risk_score"] >= 25:
                result["risk_level"] = "MEDIUM"
            else:
                result["risk_level"] = "LOW"
        
        if "hiddenBreaches" in data.get("ret", {}):
            result["hidden_breaches"] = data["ret"]["hiddenBreaches"]
        
        return result
    
    def get_breach_details(self, breach_id):
        """Get detailed information about a specific breach"""
        # This would require a different endpoint
        # Placeholder for now
        return {
            "breach_id": breach_id,
            "name": self.breach_labels.get(breach_id, "Unknown"),
            "description": "Detailed breach information would be here"
        }
    
    def search_bulk(self, emails):
        """Search multiple emails"""
        results = []
        for email in emails[:10]:  # Max 10 per request
            result = self.search_email(email)
            results.append({
                "email": email,
                "total_breaches": result.get("total_breaches", 0),
                "risk_level": result.get("risk_level", "UNKNOWN"),
                "success": result.get("success", False)
            })
            time.sleep(1)  # Respect rate limits
        return results


# Initialize API
breach_api = DataBreachAPI()

# ============ FLASK API ENDPOINTS ============

@app.route('/')
def home():
    return jsonify({
        "service": "DataBreach.com API",
        "version": "2.0",
        "author": "SKH HACKER",
        "description": "Check if email appears in known data breaches",
        "endpoints": {
            "/check/<email>": "GET - Check email for breaches",
            "/check": "POST - JSON request with email",
            "/bulk": "POST - Bulk email check (max 10)",
            "/breach/<breach_id>": "GET - Get breach details",
            "/stats": "GET - API statistics"
        },
        "example": "/check/rit16282@gmail.com"
    })


@app.route('/check/<email>', methods=['GET'])
@rate_limit
def check_email(email):
    """Check email for data breaches"""
    
    result = breach_api.search_email(email)
    
    if result.get("success"):
        # Clean output for readability
        output = {
            "success": True,
            "email": result["email"],
            "checked_at": result["checked_at"],
            "total_breaches": result["total_breaches"],
            "risk_score": result.get("risk_score", 0),
            "risk_level": result.get("risk_level", "UNKNOWN"),
            "breaches": []
        }
        
        for breach in result.get("breaches", []):
            output["breaches"].append({
                "name": breach["name"],
                "attack_date": breach["attack_date"],
                "data_found": breach.get("data_found", []),
                "password_exposed": breach.get("password_exposed", False),
                "total_records": breach.get("total_records"),
                "description": breach.get("description", "")[:200]
            })
        
        output["summary"] = result.get("summary", {})
        
        return jsonify(output)
    else:
        return jsonify({"error": result.get("error"), "success": False}), 400


@app.route('/check', methods=['POST'])
@rate_limit
def check_email_post():
    """POST request to check email"""
    data = request.get_json()
    email = data.get('email')
    
    if not email:
        return jsonify({"error": "Email required"}), 400
    
    result = breach_api.search_email(email)
    return jsonify(result)


@app.route('/bulk', methods=['POST'])
@rate_limit
def bulk_check():
    """Bulk email check (max 10)"""
    data = request.get_json()
    emails = data.get('emails', [])
    
    if not emails:
        return jsonify({"error": "Provide 'emails' array"}), 400
    
    if len(emails) > 10:
        return jsonify({"error": "Maximum 10 emails per request"}), 400
    
    results = breach_api.search_bulk(emails)
    
    return jsonify({
        "total": len(results),
        "timestamp": datetime.now().isoformat(),
        "results": results
    })


@app.route('/breach/<breach_id>', methods=['GET'])
def get_breach(breach_id):
    """Get breach details"""
    result = breach_api.get_breach_details(breach_id)
    return jsonify(result)


@app.route('/stats', methods=['GET'])
def get_stats():
    return jsonify({
        "status": "healthy",
        "cache_size": len(breach_api.cache),
        "timestamp": datetime.now().isoformat()
    })


@app.route('/cache/clear', methods=['POST'])
def clear_cache():
    breach_api.cache.clear()
    return jsonify({"message": "Cache cleared"})


# ============ MAIN ============
if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║     ██████╗  █████╗ ████████╗ █████╗ ██████╗ ██████╗ ███████╗
║     ██╔══██╗██╔══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔══██╗██╔════╝
║     ██║  ██║███████║   ██║   ███████║██████╔╝██████╔╝█████╗  
║     ██║  ██║██╔══██║   ██║   ██╔══██║██╔══██╗██╔══██╗██╔══╝  
║     ██████╔╝██║  ██║   ██║   ██║  ██║██║  ██║██████╔╝███████╗
║     ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝
║                                                              ║
║         🔥 DATABREACH.COM API - WORKING 🔥                   ║
║                                                              ║
║  📌 Features:                                               ║
║     ✅ Email breach lookup                                  ║
║     ✅ Multiple breach detection                            ║
║     ✅ Breach details (date, records, description)         ║
║     ✅ Risk score calculation                               ║
║     ✅ Password exposure detection                          ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    app.run(host='0.0.0.0', port=5000, debug=True)