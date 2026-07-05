def calculate_risk(email_data, vt_results):
    score = 0
    reasons = []

    urls = email_data.get("urls", [])
    ips = email_data.get("ips", [])
    attachments = email_data.get("attachments", [])

    if urls:
        score += 20
        reasons.append("Email contains clickable URLs")

    if ips:
        score += 10
        reasons.append("Email contains IP addresses")

    if attachments:
        score += 20
        reasons.append("Email contains attachments")

    if email_data.get("spf") != "PASS":
        score += 15
        reasons.append("SPF failed or not found")

    if email_data.get("dkim") != "PASS":
        score += 15
        reasons.append("DKIM failed or not found")

    if email_data.get("dmarc") != "PASS":
        score += 15
        reasons.append("DMARC failed or not found")

    if email_data.get("sender_mismatch"):
        score += 20
        reasons.append("Sender domain mismatch detected")

    if email_data.get("reply_to_mismatch"):
        score += 15
        reasons.append("Reply-To domain mismatch detected")

    for result in vt_results:
        malicious = result.get("malicious", 0)
        suspicious = result.get("suspicious", 0)

        if malicious > 0:
            score += 40
            reasons.append("VirusTotal detected malicious URL")

        if suspicious > 0:
            score += 20
            reasons.append("VirusTotal detected suspicious URL")

    if score > 100:
        score = 100

    if score >= 70:
        level = "High"
    elif score >= 40:
        level = "Medium"
    else:
        level = "Low"

    return {
        "score": score,
        "level": level,
        "reasons": reasons
    }
