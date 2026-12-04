"""Domain vocabularies shared by models, schemas and the analysis engine."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class UserStatus(StrEnum):
    ACTIVE = "active"
    INVITED = "invited"
    DISABLED = "disabled"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def from_score(cls, score: int) -> "Severity":
        if score >= 80:
            return cls.CRITICAL
        if score >= 60:
            return cls.HIGH
        if score >= 40:
            return cls.MEDIUM
        if score >= 20:
            return cls.LOW
        return cls.INFO


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Classification(StrEnum):
    """The overall conclusion — deliberately separate from risk score and confidence."""

    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class TriageStatus(StrEnum):
    NEW = "new"
    IN_REVIEW = "in_review"
    CONFIRMED_SAFE = "confirmed_safe"
    CONFIRMED_PHISHING = "confirmed_phishing"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


class AnalysisStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class AnalysisStage(StrEnum):
    QUEUED = "queued"
    PARSING = "parsing"
    HEADERS = "headers"
    AUTHENTICATION = "authentication"
    URLS = "urls"
    CONTENT = "content"
    ATTACHMENTS = "attachments"
    THREAT_INTEL = "threat_intel"
    SCORING = "scoring"
    AI = "ai"
    REPORT = "report"
    DONE = "done"


STAGE_ORDER: list[AnalysisStage] = [
    AnalysisStage.QUEUED,
    AnalysisStage.PARSING,
    AnalysisStage.HEADERS,
    AnalysisStage.AUTHENTICATION,
    AnalysisStage.URLS,
    AnalysisStage.CONTENT,
    AnalysisStage.ATTACHMENTS,
    AnalysisStage.THREAT_INTEL,
    AnalysisStage.SCORING,
    AnalysisStage.AI,
    AnalysisStage.REPORT,
    AnalysisStage.DONE,
]

STAGE_LABELS: dict[AnalysisStage, str] = {
    AnalysisStage.QUEUED: "Queued",
    AnalysisStage.PARSING: "Parsing message",
    AnalysisStage.HEADERS: "Analyzing headers",
    AnalysisStage.AUTHENTICATION: "Verifying authentication",
    AnalysisStage.URLS: "Extracting URLs",
    AnalysisStage.CONTENT: "Analyzing content",
    AnalysisStage.ATTACHMENTS: "Inspecting attachments",
    AnalysisStage.THREAT_INTEL: "Checking threat intelligence",
    AnalysisStage.SCORING: "Generating risk assessment",
    AnalysisStage.AI: "Generating AI explanation",
    AnalysisStage.REPORT: "Building report",
    AnalysisStage.DONE: "Complete",
}


class FindingCategory(StrEnum):
    AUTHENTICATION = "authentication"
    SENDER_IDENTITY = "sender_identity"
    URL = "url"
    DOMAIN = "domain"
    CONTENT = "content"
    ATTACHMENT = "attachment"
    REPUTATION = "reputation"
    SOCIAL_ENGINEERING = "social_engineering"
    INFRASTRUCTURE = "infrastructure"


class AuthMechanism(StrEnum):
    SPF = "spf"
    DKIM = "dkim"
    DMARC = "dmarc"


class AuthResult(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    POLICY = "policy"
    UNKNOWN = "unknown"


class IndicatorType(StrEnum):
    DOMAIN = "domain"
    URL = "url"
    IP = "ip"
    HASH = "hash"
    EMAIL = "email"


class Reputation(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    HARMLESS = "harmless"
    UNKNOWN = "unknown"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ReportFormat(StrEnum):
    PDF = "pdf"
    JSON = "json"


class AuditAction(StrEnum):
    USER_LOGIN = "USER_LOGIN"
    USER_LOGIN_FAILED = "USER_LOGIN_FAILED"
    USER_LOGOUT = "USER_LOGOUT"
    USER_CREATED = "USER_CREATED"
    USER_UPDATED = "USER_UPDATED"
    USER_DEACTIVATED = "USER_DEACTIVATED"
    EMAIL_UPLOADED = "EMAIL_UPLOADED"
    EMAIL_ANALYZED = "EMAIL_ANALYZED"
    EMAIL_REANALYZED = "EMAIL_REANALYZED"
    EMAIL_DELETED = "EMAIL_DELETED"
    EMAIL_MARKED_SAFE = "EMAIL_MARKED_SAFE"
    EMAIL_MARKED_PHISHING = "EMAIL_MARKED_PHISHING"
    EMAIL_STATUS_CHANGED = "EMAIL_STATUS_CHANGED"
    EMAIL_ASSIGNED = "EMAIL_ASSIGNED"
    INCIDENT_CREATED = "INCIDENT_CREATED"
    INCIDENT_UPDATED = "INCIDENT_UPDATED"
    INCIDENT_NOTE_ADDED = "INCIDENT_NOTE_ADDED"
    REPORT_GENERATED = "REPORT_GENERATED"
    RULE_CHANGED = "RULE_CHANGED"
    API_KEY_CREATED = "API_KEY_CREATED"
    API_KEY_REVOKED = "API_KEY_REVOKED"


class DataOrigin(StrEnum):
    """Keeps seeded demo records unambiguously separate from real analyst work."""

    LIVE = "live"
    DEMO = "demo"
