"""ORM models. Importing this package registers every table on `Base.metadata`."""

from app.models.api_key import ApiKey
from app.models.audit import AuditLog
from app.models.detection import DetectionRule
from app.models.email import (
    Analysis,
    Attachment,
    Email,
    EmailAuthentication,
    EmailBody,
    EmailHeader,
    EmailHop,
    EmailUrl,
    Finding,
)
from app.models.incident import Incident, IncidentEmail, IncidentEvent
from app.models.intel import DomainProfile, Indicator, IndicatorEmail, ThreatIntelResult
from app.models.report import Report
from app.models.user import User

__all__ = [
    "Analysis",
    "ApiKey",
    "Attachment",
    "AuditLog",
    "DetectionRule",
    "DomainProfile",
    "Email",
    "EmailAuthentication",
    "EmailBody",
    "EmailHeader",
    "EmailHop",
    "EmailUrl",
    "Finding",
    "Incident",
    "IncidentEmail",
    "IncidentEvent",
    "Indicator",
    "IndicatorEmail",
    "Report",
    "ThreatIntelResult",
    "User",
]
