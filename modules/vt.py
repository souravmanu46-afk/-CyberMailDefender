import os
import base64
import requests


VT_API_KEY = os.getenv("VT_API_KEY")


def encode_url(url):
    encoded = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    return encoded


def check_url_virustotal(url):
    if not VT_API_KEY:
        return {
            "url": url,
            "status": "unknown",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "source": "VirusTotal",
            "error": "VT_API_KEY not set"
        }

    url_id = encode_url(url)

    headers = {
        "x-apikey": VT_API_KEY
    }

    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        response = requests.get(api_url, headers=headers, timeout=15)

        if response.status_code != 200:
            return {
                "url": url,
                "status": "unknown",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "source": "VirusTotal",
                "error": f"HTTP {response.status_code}"
            }

        data = response.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        if malicious > 0:
            status = "malicious"
        elif suspicious > 0:
            status = "suspicious"
        elif harmless > 0:
            status = "safe"
        else:
            status = "unknown"

        return {
            "url": url,
            "status": status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "source": "VirusTotal",
            "error": None
        }

    except Exception as e:
        return {
            "url": url,
            "status": "unknown",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "source": "VirusTotal",
            "error": str(e)
        }
