import email
from email import policy
from email.message import EmailMessage
from fastapi import FastAPI, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
import hashlib
import re
import requests
import Levenshtein
from typing import Dict, Any, List

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

COMMON_BRANDS = [
    "microsoft.com", "google.com", "paypal.com", "amazon.com", "apple.com",
    "bankofamerica.com", "chase.com", "netflix.com", "facebook.com",
    "linkedin.com", "wellsfargo.com", "dropbox.com", "dhl.com",
    "fedex.com", "ups.com"
]

PHISHING_PHRASES = {
    "verify your account": 10,
    "urgent action required": 10,
    "click here immediately": 15,
    "your account will be suspended": 15,
    "confirm your password": 15,
    "wire transfer": 20,
    "act now": 10,
    "login to confirm": 10,
    "unauthorized login attempt": 10,
    "payment declined": 10,
    "won the lottery": 15
}

def extract_domain(email_address: str) -> str:
    if not email_address:
        return ""
    match = re.search(r'@([\w.-]+)', email_address)
    return match.group(1).lower() if match else ""

def check_lookalike(domain: str) -> bool:
    if not domain:
        return False
    if domain in COMMON_BRANDS:
        return False # Exact match is not a lookalike (though might be spoofed, handled by SPF)
    for brand in COMMON_BRANDS:
        if 1 <= Levenshtein.distance(domain, brand) <= 2:
            return True
    return False

def extract_ip(received_headers: List[str]) -> str:
    if not received_headers:
        return ""
    for header in received_headers:
        # Simple extraction of first IPv4 in the Received header
        match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', header)
        if match:
            return match.group(0)
    return ""

def geolocate_ip(ip: str) -> Dict[str, Any]:
    if not ip:
        return {"country": "Unknown", "city": "Unknown", "demo_data": True, "ip": "192.0.2.1"}
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        data = resp.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country"),
                "city": data.get("city"),
                "demo_data": False,
                "ip": ip
            }
    except Exception:
        pass
    return {"country": "Demoland", "city": "Demoville", "demo_data": True, "ip": "203.0.113.42"}

@app.post("/analyze")
async def analyze_email(file: UploadFile = File(...)):
    raw_bytes = await file.read()
    evidence_hash = hashlib.sha256(raw_bytes).hexdigest()
    
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    
    # Extraction
    frm = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    subject = str(msg.get("Subject", ""))
    auth_results = str(msg.get("Authentication-Results", ""))
    received_headers = msg.get_all("Received", [])
    
    # Body extraction
    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    body_text += payload.decode('utf-8', errors='ignore')
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body_text = payload.decode('utf-8', errors='ignore')

    urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', body_text)
    
    # Analysis
    indicators = []
    score = 0
    
    # 1. Header/Protocol Analysis
    spf_pass = "spf=pass" in auth_results.lower()
    dkim_pass = "dkim=pass" in auth_results.lower()
    dmarc_pass = "dmarc=pass" in auth_results.lower()
    
    if not auth_results:
        indicators.append({"indicator": "Authentication-Results Header: NOT PRESENT", "detected": True})
        score += 25
    else:
        if not spf_pass:
            indicators.append({"indicator": "SPF: FAIL or Missing", "detected": True})
            score += 25
        if not dkim_pass:
            indicators.append({"indicator": "DKIM: FAIL or Missing", "detected": True})
            score += 25
        if not dmarc_pass:
            indicators.append({"indicator": "DMARC: FAIL or Missing", "detected": True})
            score += 25

    from_domain = extract_domain(frm)
    reply_to_domain = extract_domain(reply_to)
    
    if reply_to_domain and from_domain != reply_to_domain:
        indicators.append({"indicator": "From / Reply-To Domain Mismatch", "detected": True})
        score += 15

    # 2. Lookalike domain
    is_lookalike = check_lookalike(from_domain)
    if is_lookalike:
        indicators.append({"indicator": f"Lookalike Domain Detected: {from_domain}", "detected": True})
        score += 20
        
    # 3. Phishing Phrases
    phishing_score = 0
    body_lower = body_text.lower()
    detected_phrases = []
    for phrase, weight in PHISHING_PHRASES.items():
        if phrase in body_lower:
            phishing_score += weight
            detected_phrases.append(phrase)
            
    if phishing_score > 0:
        capped_phishing_score = min(phishing_score, 20)
        score += capped_phishing_score
        indicators.append({"indicator": f"Urgent/Phishing Language Detected ({', '.join(detected_phrases)})", "detected": True})

    # 4. URL Analysis
    if len(urls) > 0:
        # Simple heuristic for prototype: any URL combined with other flags is suspicious, or just flag presence if excessive
        # The requirements say "suspicious URL = 15pts", maybe just if there's a lookalike domain in the URL?
        # Let's just do a basic check on URLs for IP-based links or lookalikes.
        suspicious_urls = []
        for u in urls:
            domain_match = re.search(r'https?://([^/:]+)', u)
            if domain_match:
                u_domain = domain_match.group(1)
                if check_lookalike(u_domain) or re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', u_domain):
                    suspicious_urls.append(u)
                    
        if suspicious_urls:
            indicators.append({"indicator": "Suspicious URL(s) Detected", "detected": True})
            score += 15

    # 5. IP & Geolocation
    ip_address = extract_ip(received_headers)
    geo_info = geolocate_ip(ip_address)

    # Classification
    score = min(score, 100)
    if score <= 20:
        classification = "Legitimate"
    elif score <= 40:
        classification = "Suspicious"
    elif score <= 60:
        classification = "Impersonated"
    elif score <= 80:
        classification = "Phishing"
    else:
        classification = "Fraud/BEC"

    return {
        "classification": classification,
        "score": score,
        "sender_info": {
            "from": frm,
            "reply_to": reply_to,
            "ip": geo_info["ip"],
            "country": geo_info["country"],
            "city": geo_info["city"],
            "demo_data": geo_info["demo_data"]
        },
        "indicators": indicators,
        "evidence_hash": evidence_hash,
        "evidence_note": "Prototype simulation — Hyperledger Fabric anchoring is the next integration stage"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
