from datetime import datetime
from zoneinfo import ZoneInfo
from database import db


def india_time():
    return datetime.now(ZoneInfo("Asia/Kolkata"))


class CaseActivity(db.Model):

    __tablename__ = "case_activity"

    id = db.Column(db.Integer, primary_key=True)

    case_id = db.Column(
        db.String(30),
        nullable=False
    )

    action = db.Column(
        db.String(100),
        nullable=False
    )

    details = db.Column(
        db.Text,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=india_time
    )
