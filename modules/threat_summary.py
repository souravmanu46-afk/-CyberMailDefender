def generate_summary(email_data, risk, mitre_results, vt_results):
    findings = []
    recommendations = []

    if email_data.get("urls"):
        findings.append(f"Email contains {len(email_data.get('urls'))} URL(s).")
        recommendations.append("Do not click the URLs until verified.")

    if email_data.get("ips"):
        findings.append(f"Email contains {len(email_data.get('ips'))} IP address(es).")
        recommendations.append("Check the IP addresses in SIEM or threat intelligence tools.")

    if email_data.get("spf") != "PASS":
        findings.append("SPF did not pass or was not found.")
        recommendations.append("Verify sender authenticity before trusting this email.")

    if email_data.get("dkim") != "PASS":
        findings.append("DKIM did not pass or was not found.")

    if email_data.get("dmarc") != "PASS":
        findings.append("DMARC did not pass or was not found.")

    if email_data.get("sender_mismatch"):
        findings.append("Sender domain mismatch detected.")
        recommendations.append("Investigate the Return-Path and visible From address mismatch.")

    if email_data.get("reply_to_mismatch"):
        findings.append("Reply-To domain mismatch detected.")
        recommendations.append("Do not reply to this email until verified.")

    if email_data.get("attachments"):
        findings.append(f"Email contains {len(email_data.get('attachments'))} attachment(s).")
        recommendations.append("Analyze attachment hashes before opening files.")

    for result in vt_results:
        if result.get("malicious", 0) > 0:
            findings.append("VirusTotal detected a malicious URL.")
            recommendations.append("Block the malicious URL and search for related activity.")

    if mitre_results:
        findings.append(f"{len(mitre_results)} MITRE ATT&CK technique(s) mapped.")
        recommendations.append("Document mapped MITRE techniques in the investigation notes.")

    if risk.get("level") == "High":
        verdict = "High Risk Phishing Email"
        recommendations.append("Quarantine the email immediately.")
    elif risk.get("level") == "Medium":
        verdict = "Suspicious Email"
        recommendations.append("Escalate for analyst review.")
    else:
        verdict = "Low Risk Email"
        recommendations.append("Continue monitoring if similar emails appear.")

    return {
        "verdict": verdict,
        "findings": findings,
        "recommendations": list(set(recommendations))
    }
