import uuid


def generate_sigma_rule(email_data, risk):
    rule_id = str(uuid.uuid4())

    sender = email_data.get("from", "unknown")
    subject = email_data.get("subject", "unknown")
    risk_level = risk.get("level", "Low").lower()

    sigma_rule = f"""title: Suspicious Phishing Email Detected
id: {rule_id}
status: experimental
description: Detects suspicious phishing email based on sender, subject, and extracted indicators.
author: CyberMail Defender
logsource:
  category: email
detection:
  selection:
    sender: "{sender}"
    subject|contains: "{subject}"
  condition: selection
falsepositives:
  - Legitimate email with similar subject
level: {risk_level}
tags:
  - attack.initial_access
  - attack.t1566
"""

    return sigma_rule
