def map_mitre(email_data):

    techniques = []

    # Phishing Links
    if email_data.get("urls"):
        techniques.append({
            "id": "T1566.002",
            "name": "Phishing: Spearphishing Link",
            "reason": "Email contains clickable URLs."
        })

    # Attachments
    if email_data.get("attachment_count", 0) > 0:
        techniques.append({
            "id": "T1566.001",
            "name": "Phishing: Spearphishing Attachment",
            "reason": "Email contains one or more attachments."
        })

    # Sender Domain Mismatch
    if email_data.get("sender_mismatch"):
        techniques.append({
            "id": "T1583.001",
            "name": "Acquire Infrastructure: Domains",
            "reason": "Sender domain differs from Return-Path."
        })

    # Reply-To Mismatch
    if email_data.get("reply_to_mismatch"):
        techniques.append({
            "id": "T1586",
            "name": "Compromise Accounts",
            "reason": "Reply-To differs from sender."
        })

    # Suspicious Authentication
    if (
        email_data.get("spf") == "FAIL"
        or email_data.get("dkim") == "FAIL"
        or email_data.get("dmarc") == "FAIL"
    ):
        techniques.append({
            "id": "T1584",
            "name": "Compromise Infrastructure",
            "reason": "Authentication checks failed."
        })

    return techniques
