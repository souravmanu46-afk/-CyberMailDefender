from dotenv import load_dotenv
import os

load_dotenv()

from flask import Flask, render_template, request, send_file, redirect, url_for
from database import db
from modules.parser import parse_email
from modules.vt import check_url_virustotal
from modules.risk import calculate_risk
from modules.pdf_report import generate_pdf
from modules.mitre import map_mitre
from modules.threat_summary import generate_summary
from modules.ioc_export import export_iocs_csv
from modules.sigma_generator import generate_sigma_rule
from modules.sigma_export import export_sigma_rule
from models.email_analysis import EmailAnalysis
from models.case_activity import CaseActivity

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-only-secret-key")

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///phishshield.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db.init_app(app)

@app.route("/")
def dashboard():
    total_emails = EmailAnalysis.query.count()
    high_risk = EmailAnalysis.query.filter_by(risk_level="High").count()
    medium_risk = EmailAnalysis.query.filter_by(risk_level="Medium").count()
    low_risk = EmailAnalysis.query.filter_by(risk_level="Low").count()

    recent_analyses = EmailAnalysis.query.order_by(
        EmailAnalysis.id.desc()
    ).limit(5).all()

    return render_template(
        "dashboard.html",
        total_emails=total_emails,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        recent_analyses=recent_analyses
    )


@app.route("/upload", methods=["GET", "POST"])
def upload_email():
    if request.method == "POST":
        uploaded_file = request.files.get("email")

        if uploaded_file:
            if not uploaded_file.filename.lower().endswith(".eml"):
                return render_template(
                    "upload.html",
                    error="Please upload a valid .eml file."
                )

            filepath = "uploads/" + uploaded_file.filename
            uploaded_file.save(filepath)

            email_data = parse_email(filepath)

            vt_results = []
            for url in email_data.get("urls", []):
                result = check_url_virustotal(url)
                vt_results.append(result)

            risk = calculate_risk(email_data, vt_results)
            mitre_results = map_mitre(email_data)
            summary = generate_summary(email_data, risk, mitre_results, vt_results)
            sigma_rule = generate_sigma_rule(email_data, risk)

            analysis = EmailAnalysis(
                sender=email_data.get("from"),
                recipient=email_data.get("to"),
                subject=email_data.get("subject"),
                date=email_data.get("date"),
                filename=uploaded_file.filename,
                risk_score=risk.get("score"),
                risk_level=risk.get("level"),
                severity=risk.get("level"),
                status="Open",
                analyst="Sourav",
                resolution="Pending"
            )

            db.session.add(analysis)
            db.session.flush()

            analysis.case_id = f"CASE-{analysis.id:06d}"

            activity = CaseActivity(
                case_id=analysis.case_id,
                action="Case Created",
                details="Email uploaded and phishing investigation case created."
            )

            db.session.add(activity)
            db.session.commit()

            return render_template(
                "analysis.html",
                email=email_data,
                vt_results=vt_results,
                risk=risk,
                mitre_results=mitre_results,
                summary=summary,
                sigma_rule=sigma_rule,
                analysis_id=analysis.id
            )

    return render_template("upload.html")


@app.route("/history")
def history():
    analyses = EmailAnalysis.query.order_by(
        EmailAnalysis.id.desc()
    ).all()

    return render_template(
        "history.html",
        analyses=analyses
    )


@app.route("/analysis/<int:analysis_id>")
def view_analysis(analysis_id):
    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    activities = CaseActivity.query.filter_by(
        case_id=analysis.case_id
    ).order_by(
        CaseActivity.created_at.desc()
    ).all()

    risk = {
        "score": analysis.risk_score,
        "level": analysis.risk_level
    }

    return render_template(
        "case_details.html",
        analysis=analysis,
        activities=activities,
        risk=risk
    )


@app.route("/case/<int:analysis_id>/edit", methods=["GET", "POST"])
def edit_case(analysis_id):
    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    if request.method == "POST":
        analysis.status = request.form.get("status")
        analysis.severity = request.form.get("severity")
        analysis.analyst = request.form.get("analyst")
        analysis.resolution = request.form.get("resolution")
        analysis.notes = request.form.get("notes")

        activity = CaseActivity(
            case_id=analysis.case_id,
            action="Case Updated",
            details=f"Status: {analysis.status}, Severity: {analysis.severity}, Resolution: {analysis.resolution}"
        )

        db.session.add(activity)
        db.session.commit()

        return redirect(
            url_for("view_analysis", analysis_id=analysis.id)
        )

    return render_template(
        "edit_case.html",
        analysis=analysis
    )


@app.route("/case/<int:analysis_id>/iocs")
def view_iocs(analysis_id):

    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename

    email_data = parse_email(filepath)

    urls = email_data.get("urls", [])
    domains = email_data.get("domains", [])
    ips = email_data.get("ips", [])

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="IOC Dashboard Viewed",
        details="Analyst viewed extracted indicators of compromise."
    )

    db.session.add(activity)
    db.session.commit()

    return render_template(
        "ioc_dashboard.html",
        analysis=analysis,
        email=email_data,
        urls=urls,
        domains=domains,
        ips=ips
    )


@app.route("/case/<int:analysis_id>/threat-intel")
def threat_intel(analysis_id):
    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    vt_results = []
    for url in email_data.get("urls", []):
        result = check_url_virustotal(url)
        vt_results.append(result)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="Threat Intelligence Viewed",
        details="Analyst viewed threat intelligence reputation results."
    )

    db.session.add(activity)
    db.session.commit()

    # Fetch all timeline activities for this case
    activities = CaseActivity.query.filter_by(
        case_id=analysis.case_id
    ).order_by(
        CaseActivity.created_at.desc()
    ).all()

    return render_template(
        "threat_intel.html",
        analysis=analysis,
        email=email_data,
        vt_results=vt_results,
        activities=activities
    )


# ==========================================================
# THREAT HUNTING DASHBOARD
# ==========================================================

@app.route("/threat-hunting")
def threat_hunting():

    total_cases = EmailAnalysis.query.count()

    high_cases = EmailAnalysis.query.filter_by(
        severity="High"
    ).count()

    medium_cases = EmailAnalysis.query.filter_by(
        severity="Medium"
    ).count()

    low_cases = EmailAnalysis.query.filter_by(
        severity="Low"
    ).count()

    open_cases = EmailAnalysis.query.filter_by(
        status="Open"
    ).count()

    investigating_cases = EmailAnalysis.query.filter_by(
        status="Investigating"
    ).count()

    resolved_cases = EmailAnalysis.query.filter_by(
        status="Resolved"
    ).count()

    recent_high_cases = EmailAnalysis.query.filter_by(
        severity="High"
    ).order_by(
        EmailAnalysis.id.desc()
    ).limit(10).all()

    return render_template(
        "threat_hunting.html",
        total_cases=total_cases,
        high_cases=high_cases,
        medium_cases=medium_cases,
        low_cases=low_cases,
        open_cases=open_cases,
        investigating_cases=investigating_cases,
        resolved_cases=resolved_cases,
        recent_high_cases=recent_high_cases
    )

@app.route("/report/<int:analysis_id>")
def download_report(analysis_id):
    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    email_data = {
        "from": analysis.sender,
        "to": analysis.recipient,
        "subject": analysis.subject,
        "date": analysis.date
    }

    risk = {
        "score": analysis.risk_score,
        "level": analysis.risk_level
    }

    report_path = f"reports/analysis_{analysis.id}.pdf"

    generate_pdf(report_path, email_data, risk)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="PDF Report Downloaded",
        details="PDF investigation report was generated and downloaded."
    )

    db.session.add(activity)
    db.session.commit()

    return send_file(
        report_path,
        as_attachment=True,
        download_name=f"phishshield_report_{analysis.id}.pdf"
    )


@app.route("/export-iocs/<int:analysis_id>")
def export_iocs(analysis_id):
    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    csv_path = f"reports/iocs_{analysis.id}.csv"

    export_iocs_csv(csv_path, email_data)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="IOC CSV Exported",
        details="Indicators of Compromise were exported as CSV."
    )

    db.session.add(activity)
    db.session.commit()

    return send_file(
        csv_path,
        as_attachment=True,
        download_name=f"phishshield_iocs_{analysis.id}.csv"
    )


@app.route("/export-sigma/<int:analysis_id>")
def export_sigma(analysis_id):
    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    risk = {
        "score": analysis.risk_score,
        "level": analysis.risk_level
    }

    sigma_rule = generate_sigma_rule(email_data, risk)
    sigma_path = f"reports/sigma_rule_{analysis.id}.yml"

    export_sigma_rule(sigma_path, sigma_rule)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="Sigma Rule Exported",
        details="Sigma detection rule was generated and downloaded."
    )

    db.session.add(activity)
    db.session.commit()

    return send_file(
        sigma_path,
        as_attachment=True,
        download_name=f"phishshield_sigma_{analysis.id}.yml"
    )


@app.route("/reports")
def reports():

    analyses = EmailAnalysis.query.order_by(
        EmailAnalysis.id.desc()
    ).all()

    return render_template(
        "reports.html",
        analyses=analyses
    )
    
    
    # ==========================================================
# REPORTS CENTER
# ==========================================================


# ==========================================================
# ENTERPRISE IOC DASHBOARD
# ==========================================================

@app.route("/ioc-dashboard")
def ioc_dashboard():

    analyses = EmailAnalysis.query.order_by(
        EmailAnalysis.created_at.desc()
    ).all()

    return render_template(
        "ioc_dashboard_main.html",
        analyses=analyses
    )
    
    
    # ==========================================================
# ENTERPRISE THREAT INTELLIGENCE CENTER
# ==========================================================


@app.route("/threat-intelligence")
def threat_intelligence():

    analyses = EmailAnalysis.query.order_by(
        EmailAnalysis.created_at.desc()
    ).all()

    total_urls = 0
    total_domains = 0
    high_risk_cases = 0
    safe_cases = 0

    for analysis in analyses:
        filepath = "uploads/" + analysis.filename

        try:
            email_data = parse_email(filepath)

            total_urls += len(email_data.get("urls", []))
            total_domains += len(email_data.get("domains", []))

        except Exception:
            pass

        if analysis.risk_level == "High":
            high_risk_cases += 1

        if analysis.risk_level == "Low":
            safe_cases += 1

    return render_template(
        "threat_intelligence_main.html",
        analyses=analyses,
        total_urls=total_urls,
        total_domains=total_domains,
        high_risk_cases=high_risk_cases,
        safe_cases=safe_cases
    )
    
    
    # ==========================================================
# EMAIL HEADER ANALYSIS
# ==========================================================

@app.route("/case/<int:analysis_id>/headers")
def header_analysis(analysis_id):

    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="Header Analysis Viewed",
        details="Analyst reviewed SPF, DKIM, DMARC and sender mismatch indicators."
    )

    db.session.add(activity)
    db.session.commit()

    return render_template(
        "header_analysis.html",
        analysis=analysis,
        email=email_data
    )
    
    
    # ==========================================================
# AI INVESTIGATION SUMMARY
# ==========================================================

@app.route("/case/<int:analysis_id>/ai-summary")
def ai_summary(analysis_id):

    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    risk = {
        "score": analysis.risk_score,
        "level": analysis.risk_level
    }

    mitre_results = map_mitre(email_data)

    vt_results = []
    for url in email_data.get("urls", []):
        result = check_url_virustotal(url)
        vt_results.append(result)

    summary = generate_summary(
        email_data,
        risk,
        mitre_results,
        vt_results
    )

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="AI Summary Viewed",
        details="Analyst generated AI investigation summary."
    )

    db.session.add(activity)
    db.session.commit()

    return render_template(
        "ai_summary.html",
        analysis=analysis,
        email=email_data,
        risk=risk,
        mitre_results=mitre_results,
        vt_results=vt_results,
        summary=summary
    )
    
    
    # ==========================================================
# DETECTION RULES CENTER
# ==========================================================

@app.route("/case/<int:analysis_id>/detection-rules")
def detection_rules(analysis_id):

    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    risk = {
        "score": analysis.risk_score,
        "level": analysis.risk_level
    }

    sigma_rule = generate_sigma_rule(email_data, risk)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="Detection Rules Viewed",
        details="Analyst viewed generated Sigma, SPL, KQL and YARA rules."
    )

    db.session.add(activity)
    db.session.commit()

    return render_template(
        "detection_rules.html",
        analysis=analysis,
        email=email_data,
        sigma_rule=sigma_rule
    )
    
    
    # ==========================================================
# EXECUTIVE SOC DASHBOARD
# ==========================================================

@app.route("/executive-dashboard")
def executive_dashboard():

    analyses = EmailAnalysis.query.order_by(
        EmailAnalysis.created_at.desc()
    ).all()

    total_cases = EmailAnalysis.query.count()
    open_cases = EmailAnalysis.query.filter_by(status="Open").count()
    resolved_cases = EmailAnalysis.query.filter_by(status="Resolved").count()
    high_cases = EmailAnalysis.query.filter_by(severity="High").count()

    risk_scores = [
        analysis.risk_score for analysis in analyses
        if analysis.risk_score is not None
    ]

    avg_risk = 0

    if risk_scores:
        avg_risk = round(sum(risk_scores) / len(risk_scores))

    recent_cases = EmailAnalysis.query.order_by(
        EmailAnalysis.id.desc()
    ).limit(5).all()

    return render_template(
        "executive_dashboard.html",
        total_cases=total_cases,
        open_cases=open_cases,
        resolved_cases=resolved_cases,
        high_cases=high_cases,
        avg_risk=avg_risk,
        recent_cases=recent_cases
    )
    
    
    # ==========================================================
# THREAT HUNTING SEARCH CONSOLE
# ==========================================================

@app.route("/hunt", methods=["GET", "POST"])
def hunt_console():

    query = ""
    results = []

    if request.method == "POST":
        query = request.form.get("query", "").strip().lower()

        analyses = EmailAnalysis.query.order_by(
            EmailAnalysis.created_at.desc()
        ).all()

        for analysis in analyses:
            filepath = "uploads/" + analysis.filename

            try:
                email_data = parse_email(filepath)

                found_locations = []

                searchable_items = {
                    "Case ID": analysis.case_id,
                    "Sender": analysis.sender,
                    "Recipient": analysis.recipient,
                    "Subject": analysis.subject,
                    "Body": email_data.get("body", ""),
                    "URLs": " ".join(email_data.get("urls", [])),
                    "Domains": " ".join(email_data.get("domains", [])),
                    "IPs": " ".join(email_data.get("ips", [])),
                    "Email Addresses": " ".join(email_data.get("email_addresses", [])),
                }

                for location, value in searchable_items.items():
                    if value and query in str(value).lower():
                        found_locations.append(location)

                for attachment in email_data.get("attachments", []):
                    attachment_text = " ".join([
                        attachment.get("filename", ""),
                        attachment.get("md5", ""),
                        attachment.get("sha1", ""),
                        attachment.get("sha256", "")
                    ])

                    if query in attachment_text.lower():
                        found_locations.append("Attachment Hash")

                if found_locations:
                    results.append({
                        "analysis": analysis,
                        "locations": found_locations
                    })

            except Exception:
                pass

    return render_template(
        "hunt_console.html",
        query=query,
        results=results
    )
    
    
    # ==========================================================
# IOC RELATIONSHIP GRAPH
# ==========================================================

@app.route("/case/<int:analysis_id>/graph")
def ioc_graph(analysis_id):

    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email_data = parse_email(filepath)

    activity = CaseActivity(
        case_id=analysis.case_id,
        action="IOC Graph Viewed",
        details="Analyst viewed IOC relationship graph."
    )

    db.session.add(activity)
    db.session.commit()

    return render_template(
        "ioc_graph.html",
        analysis=analysis,
        email=email_data
    )
    
    
    # ==========================================================
# IOC CORRELATION ENGINE
# ==========================================================

@app.route("/case/<int:analysis_id>/correlation")
def ioc_correlation(analysis_id):

    current_case = EmailAnalysis.query.get_or_404(analysis_id)

    current_path = "uploads/" + current_case.filename
    current_email = parse_email(current_path)

    all_cases = EmailAnalysis.query.filter(
        EmailAnalysis.id != current_case.id
    ).order_by(
        EmailAnalysis.created_at.desc()
    ).all()

    correlations = []

    current_iocs = {
        "Sender": [current_case.sender],
        "From Domain": [current_email.get("from_domain")],
        "Reply-To": [current_email.get("reply_to")],
        "Return-Path": [current_email.get("return_path")],
        "URLs": current_email.get("urls", []),
        "Domains": current_email.get("domains", []),
        "IPs": current_email.get("ips", []),
        "Email Addresses": current_email.get("email_addresses", [])
    }

    for other_case in all_cases:
        try:
            other_path = "uploads/" + other_case.filename
            other_email = parse_email(other_path)

            other_iocs = {
                "Sender": [other_case.sender],
                "From Domain": [other_email.get("from_domain")],
                "Reply-To": [other_email.get("reply_to")],
                "Return-Path": [other_email.get("return_path")],
                "URLs": other_email.get("urls", []),
                "Domains": other_email.get("domains", []),
                "IPs": other_email.get("ips", []),
                "Email Addresses": other_email.get("email_addresses", [])
            }

            matches = []

            for ioc_type, current_values in current_iocs.items():
                for value in current_values:
                    if not value or value == "Not Found":
                        continue

                    for other_value in other_iocs.get(ioc_type, []):
                        if not other_value or other_value == "Not Found":
                            continue

                        if str(value).lower() == str(other_value).lower():
                            matches.append({
                                "type": ioc_type,
                                "value": value
                            })

            if matches:
                correlations.append({
                    "case": other_case,
                    "matches": matches
                })

        except Exception:
            pass

    activity = CaseActivity(
        case_id=current_case.case_id,
        action="IOC Correlation Viewed",
        details="Analyst compared this case against previous investigations."
    )

    db.session.add(activity)
    db.session.commit()

    return render_template(
        "ioc_correlation.html",
        analysis=current_case,
        email=current_email,
        correlations=correlations
    )
    
    
@app.route("/case/<int:analysis_id>/threat-intelligence")
def threat_intelligence_case(analysis_id):

    analysis = EmailAnalysis.query.get_or_404(analysis_id)

    filepath = "uploads/" + analysis.filename
    email = parse_email(filepath)

    vt_results = []

    for url in email.get("urls", []):
        result = check_url_virustotal(url)
        vt_results.append(result)

    return render_template(
        "threat_intelligence.html",
        analysis=analysis,
        email=email,
        vt_results=vt_results
    )
    
    
@app.route("/settings")
def settings():
    return render_template("settings.html")
if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    app.run(debug=True)
