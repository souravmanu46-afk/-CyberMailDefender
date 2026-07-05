import re
import hashlib
from urllib.parse import urlparse
from email import policy
from email.parser import BytesParser


def extract_domain(email_value):
    if not email_value or email_value == "Not Found":
        return "Not Found"

    match = re.search(r'@([A-Za-z0-9.-]+)', email_value)

    if match:
        return match.group(1).lower().strip(">")

    return "Not Found"


def extract_auth_status(auth_results):
    auth_lower = auth_results.lower()

    spf = "Not Found"
    dkim = "Not Found"
    dmarc = "Not Found"

    if "spf=pass" in auth_lower:
        spf = "PASS"
    elif "spf=fail" in auth_lower:
        spf = "FAIL"

    if "dkim=pass" in auth_lower:
        dkim = "PASS"
    elif "dkim=fail" in auth_lower:
        dkim = "FAIL"

    if "dmarc=pass" in auth_lower:
        dmarc = "PASS"
    elif "dmarc=fail" in auth_lower:
        dmarc = "FAIL"

    return spf, dkim, dmarc


def hash_attachment(content):
    md5_hash = hashlib.md5(content).hexdigest()
    sha1_hash = hashlib.sha1(content).hexdigest()
    sha256_hash = hashlib.sha256(content).hexdigest()

    return md5_hash, sha1_hash, sha256_hash


def clean_url(url):
    return url.strip().rstrip(").,;]'\"")


def extract_urls(text):
    raw_urls = re.findall(r'https?://[^\s<>"\']+', text)
    return list(dict.fromkeys([clean_url(url) for url in raw_urls]))


def extract_domains_from_urls(urls):
    domains = []

    for url in urls:
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()

            if domain.startswith("www."):
                domain = domain[4:]

            if domain and domain not in domains:
                domains.append(domain)

        except Exception:
            pass

    return domains


def extract_ips(text):
    raw_ips = re.findall(
        r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
        text
    )

    valid_ips = []

    for ip in raw_ips:
        parts = ip.split(".")

        if all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
            if ip not in valid_ips:
                valid_ips.append(ip)

    return valid_ips


def extract_email_addresses(text):
    emails = re.findall(
        r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}',
        text
    )

    return list(dict.fromkeys(emails))


def parse_email(file_path):

    with open(file_path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    body = ""

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()

            if content_type in ["text/plain", "text/html"]:
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = msg.get_content()
        except Exception:
            body = ""

    headers_text = ""
    for key, value in msg.items():
        headers_text += f"{key}: {value}\n"

    full_text = headers_text + "\n" + body

    urls = extract_urls(full_text)
    domains = extract_domains_from_urls(urls)
    ips = extract_ips(full_text)
    email_addresses = extract_email_addresses(full_text)

    attachments = []

    for part in msg.walk():
        filename = part.get_filename()

        if filename:
            content = part.get_payload(decode=True)

            if content:
                md5_hash, sha1_hash, sha256_hash = hash_attachment(content)

                attachments.append({
                    "filename": filename,
                    "content_type": part.get_content_type(),
                    "size": len(content),
                    "md5": md5_hash,
                    "sha1": sha1_hash,
                    "sha256": sha256_hash
                })

    auth_results = msg.get("Authentication-Results", "Not Found")
    spf, dkim, dmarc = extract_auth_status(auth_results)

    from_domain = extract_domain(msg.get("From"))
    return_path_domain = extract_domain(msg.get("Return-Path", "Not Found"))
    reply_to_domain = extract_domain(msg.get("Reply-To", "Not Found"))

    sender_mismatch = False
    reply_to_mismatch = False

    if return_path_domain != "Not Found" and from_domain != return_path_domain:
        sender_mismatch = True

    if reply_to_domain != "Not Found" and from_domain != reply_to_domain:
        reply_to_mismatch = True

    email_data = {
        "from": msg.get("From", "Not Found"),
        "to": msg.get("To", "Not Found"),
        "subject": msg.get("Subject", "Not Found"),
        "date": msg.get("Date", "Not Found"),

        "return_path": msg.get("Return-Path", "Not Found"),
        "reply_to": msg.get("Reply-To", "Not Found"),
        "message_id": msg.get("Message-ID", "Not Found"),
        "authentication_results": auth_results,
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,

        "from_domain": from_domain,
        "return_path_domain": return_path_domain,
        "reply_to_domain": reply_to_domain,
        "sender_mismatch": sender_mismatch,
        "reply_to_mismatch": reply_to_mismatch,

        "received": msg.get_all("Received", []),
        "body": body,

        "urls": urls,
        "domains": domains,
        "ips": ips,
        "email_addresses": email_addresses,

        "attachments": attachments,
        "attachment_count": len(attachments)
    }

    return email_data
