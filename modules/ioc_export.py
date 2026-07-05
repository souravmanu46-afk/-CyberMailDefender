import csv


def export_iocs_csv(filename, email_data):

    with open(filename, "w", newline="") as csvfile:

        writer = csv.writer(csvfile)

        writer.writerow(["IOC Type", "Value"])

        writer.writerow(["Email Sender", email_data.get("from")])

        for domain in email_data.get("domains", []):
            writer.writerow(["Domain", domain])

        for url in email_data.get("urls", []):
            writer.writerow(["URL", url])

        for ip in email_data.get("ips", []):
            writer.writerow(["IP Address", ip])

        writer.writerow(["Message-ID", email_data.get("message_id")])
