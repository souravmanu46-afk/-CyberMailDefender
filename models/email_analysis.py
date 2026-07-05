from datetime import datetime
from zoneinfo import ZoneInfo
from database import db


def india_time():
    return datetime.now(ZoneInfo("Asia/Kolkata"))


class EmailAnalysis(db.Model):

    __tablename__ = "email_analysis"

    id = db.Column(db.Integer, primary_key=True)

    # Basic Email Information
    sender = db.Column(db.String(255))
    recipient = db.Column(db.String(255))
    subject = db.Column(db.String(255))
    date = db.Column(db.String(100))
    filename = db.Column(db.String(255))

    # Risk Assessment
    risk_score = db.Column(db.Integer)
    risk_level = db.Column(db.String(20))

    # SOC Case Management
    case_id = db.Column(db.String(30), unique=True)

    severity = db.Column(db.String(20), default="Medium")
    status = db.Column(db.String(30), default="Open")
    analyst = db.Column(db.String(100), default="Sourav")
    resolution = db.Column(db.String(100), default="Pending")
    notes = db.Column(db.Text, default="")

    created_at = db.Column(
        db.DateTime,
        default=india_time
    )

    updated_at = db.Column(
        db.DateTime,
        default=india_time,
        onupdate=india_time
    )
