"""Deterministic risk scoring and classification.

Design rules, in priority order:

1. **The score comes from evidence, never from an LLM.** The AI layer reads the output of
   this module; it can never write to it.
2. **Four separate numbers.** Risk (how dangerous the indicators are), severity (a band of
   risk), classification (the conclusion) and confidence (how sure we are). Collapsing
   them loses information analysts need.
3. **No single weak heuristic convicts.** Rules flagged `corroborating_only` cannot by
   themselves push a message past "suspicious"; they only sharpen a verdict that other
   evidence already supports.
4. **Saturating accumulation.** Ten medium signals should not out-score one confirmed
   malicious URL, so raw weight is mapped through a saturating curve rather than summed
   linearly to 100.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable

from app.analyzers.base import Signal
from app.engine.rules import RuleDefinition, get_rule
from app.models.enums import Classification, FindingCategory, Severity

ENGINE_VERSION = "1.2.0"

# The score curve is linear up to this point, so rule weights mean what the rule catalogue
# says they mean (a DMARC failure really is worth 20 risk). Past it, additional evidence has
# diminishing returns: stacking corroborating signals must not manufacture a 100.
_LINEAR_CEILING = 80.0
_SATURATION_CONSTANT = 45.0

# Confidence contributed by the strongest signal in each severity band.
_SEVERITY_CONFIDENCE = {
    Severity.CRITICAL: 0.94,
    Severity.HIGH: 0.82,
    Severity.MEDIUM: 0.62,
    Severity.LOW: 0.42,
    Severity.INFO: 0.25,
}

# Categories that represent independent lines of evidence. Agreement across several of them
# is what turns "several heuristics fired" into a confident verdict.
_INDEPENDENT_CATEGORIES = {
    FindingCategory.AUTHENTICATION,
    FindingCategory.SENDER_IDENTITY,
    FindingCategory.URL,
    FindingCategory.ATTACHMENT,
    FindingCategory.REPUTATION,
    FindingCategory.CONTENT,
    FindingCategory.SOCIAL_ENGINEERING,
    FindingCategory.DOMAIN,
}


@dataclass(slots=True)
class RuleConfig:
    """The tunable half of a rule, as configured by an administrator."""

    id: str
    enabled: bool
    weight: int
    severity: Severity

    @classmethod
    def from_definition(cls, definition: RuleDefinition) -> "RuleConfig":
        return cls(
            id=definition.id,
            enabled=True,
            weight=definition.weight,
            severity=definition.severity,
        )


@dataclass(slots=True)
class ScoredFinding:
    rule_id: str
    definition: RuleDefinition
    severity: Severity
    weight: int
    score_contribution: int
    confidence: float
    signal: Signal

    @property
    def category(self) -> FindingCategory:
        return self.definition.category


@dataclass(slots=True)
class ScoreResult:
    risk_score: int
    raw_score: int
    severity: Severity
    classification: Classification
    confidence: float
    findings: list[ScoredFinding] = field(default_factory=list)
    breakdown: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)

    @property
    def top_findings(self) -> list[ScoredFinding]:
        return self.findings[:5]


def _curve(raw: float) -> int:
    """Map accumulated rule weight onto a 0–100 risk score.

    Linear below `_LINEAR_CEILING` so a rule's weight is its real contribution, then
    exponentially saturating above it so no amount of piled-up evidence exceeds 100.
    """
    if raw <= 0:
        return 0
    if raw <= _LINEAR_CEILING:
        return int(round(raw))
    excess = raw - _LINEAR_CEILING
    headroom = 100.0 - _LINEAR_CEILING
    return int(round(_LINEAR_CEILING + headroom * (1.0 - math.exp(-excess / _SATURATION_CONSTANT))))


def score_signals(
    signals: Iterable[Signal],
    configs: dict[str, RuleConfig] | None = None,
) -> ScoreResult:
    """Turn analyzer signals into a risk score, severity, classification and confidence."""
    configs = configs or {}
    findings: list[ScoredFinding] = []
    skipped: list[dict] = []
    seen_rules: dict[str, ScoredFinding] = {}

    for signal in signals:
        definition = get_rule(signal.rule_id)
        if definition is None:
            skipped.append({"rule_id": signal.rule_id, "reason": "Unknown rule identifier."})
            continue
        config = configs.get(signal.rule_id) or RuleConfig.from_definition(definition)
        if not config.enabled:
            skipped.append({"rule_id": signal.rule_id, "reason": "Rule is disabled by an administrator."})
            continue

        intensity = max(0.5, min(2.0, signal.intensity))
        confidence = max(0.05, min(1.0, signal.confidence))
        # Weight is scaled by how strongly the observation matched and how sure we are of
        # it, so a hesitant match on a heavy rule cannot dominate the score. The floor of
        # 0.75 keeps a confident-enough match close to its catalogued weight.
        contribution = config.weight * intensity * (0.75 + 0.25 * confidence)

        finding = ScoredFinding(
            rule_id=definition.id,
            definition=definition,
            severity=config.severity,
            weight=config.weight,
            score_contribution=int(round(contribution)),
            confidence=confidence,
            signal=signal,
        )

        # The same rule can fire from several observations; keep the strongest instance.
        existing = seen_rules.get(definition.id)
        if existing is None or finding.score_contribution > existing.score_contribution:
            if existing is not None:
                findings.remove(existing)
            seen_rules[definition.id] = finding
            findings.append(finding)

    findings.sort(
        key=lambda f: (f.severity.rank, f.score_contribution, f.confidence), reverse=True
    )

    raw = sum(f.score_contribution for f in findings)
    risk = _curve(raw)
    severity = Severity.from_score(risk)

    substantive = [f for f in findings if not f.definition.corroborating_only]
    classification, confidence = classify(risk, findings, substantive)

    breakdown = [
        {
            "rule_id": f.rule_id,
            "name": f.definition.name,
            "category": f.definition.category.value,
            "severity": f.severity.value,
            "weight": f.weight,
            "intensity": round(max(0.5, min(2.0, f.signal.intensity)), 2),
            "confidence": round(f.confidence, 2),
            "contribution": f.score_contribution,
        }
        for f in findings
    ]

    return ScoreResult(
        risk_score=risk,
        raw_score=int(round(raw)),
        severity=severity,
        classification=classification,
        confidence=round(confidence, 3),
        findings=findings,
        breakdown=breakdown,
        skipped=skipped,
    )


def classify(
    risk: int,
    findings: list[ScoredFinding],
    substantive: list[ScoredFinding],
) -> tuple[Classification, float]:
    """Decide the conclusion and how sure we are of it.

    Classification is not a re-reading of the risk score. It asks a different question:
    what *kind* of thing is this? A message can carry a high risk score from many weak
    signals and still only warrant "suspicious", while one confirmed malicious attachment
    warrants "malicious" outright.
    """
    if not findings:
        return Classification.SAFE, 0.75

    critical = [f for f in substantive if f.severity is Severity.CRITICAL]
    high = [f for f in substantive if f.severity is Severity.HIGH]
    categories = {f.category for f in substantive}
    independent = len(categories & _INDEPENDENT_CATEGORIES)

    has_malware_evidence = any(
        f.category is FindingCategory.ATTACHMENT and f.severity is Severity.CRITICAL
        for f in substantive
    ) or any(
        f.rule_id in {"reputation.malicious_attachment", "reputation.malicious_url", "reputation.malicious_domain"}
        for f in substantive
    )

    if has_malware_evidence:
        classification = Classification.MALICIOUS
    elif critical and independent >= 2:
        classification = Classification.PHISHING
    elif len(high) >= 2 and independent >= 2:
        classification = Classification.PHISHING
    elif critical or high or risk >= 40:
        classification = Classification.SUSPICIOUS
    elif substantive:
        classification = Classification.SUSPICIOUS if risk >= 25 else Classification.SAFE
    else:
        # Only corroborating-only rules fired: never enough on its own.
        classification = Classification.SAFE if risk < 25 else Classification.SUSPICIOUS

    # --- confidence -------------------------------------------------------------
    # Driven by evidence quality, not by the score: how strong is the best signal, how many
    # independent lines of evidence agree, and how certain were the individual matches.
    if not substantive:
        base = 0.55 if classification is Classification.SAFE else 0.4
    else:
        strongest = max(_SEVERITY_CONFIDENCE[f.severity] for f in substantive)
        corroboration = min(0.18, 0.06 * max(0, independent - 1))
        mean_signal_confidence = sum(f.confidence for f in substantive) / len(substantive)
        base = strongest * (0.75 + 0.25 * mean_signal_confidence) + corroboration

    if classification is Classification.SAFE and not substantive:
        # Absence of evidence is weaker than presence of it; say so honestly.
        base = 0.7 - min(0.2, 0.03 * len(findings))

    return classification, max(0.2, min(0.98, base))


def recommended_actions(result: ScoreResult) -> list[str]:
    """Deterministic recommendations derived from what actually fired.

    The AI layer may add prose around these, but this list stands on its own so the product
    still gives an analyst a next step when no AI provider is configured.
    """
    actions: list[str] = []
    rule_ids = {f.rule_id for f in result.findings}

    if result.classification in (Classification.PHISHING, Classification.MALICIOUS):
        actions.append("Do not interact with the message: no links, no attachments, no replies.")
        actions.append("Quarantine the message and search the mail estate for other copies.")
    elif result.classification is Classification.SUSPICIOUS:
        actions.append("Verify the sender through an independent, previously known channel.")

    if rule_ids & {"reputation.malicious_url", "url.brand_in_subdomain", "url.anchor_mismatch", "url.ip_literal"}:
        actions.append("Block the destination domain and URL at the web proxy.")
    if rule_ids & {"reputation.malicious_attachment", "attachment.executable", "attachment.script", "attachment.lnk_or_iso"}:
        actions.append("Isolate any endpoint that opened the attachment and hunt for its SHA-256.")
    if rule_ids & {"auth.dmarc_fail", "auth.spf_fail", "auth.dkim_fail"}:
        actions.append("Treat the From address as unverified; confirm the sender out of band.")
    if rule_ids & {"content.credential_request", "content.credential_form"}:
        actions.append("Reset credentials for any recipient who may have submitted them.")
    if rule_ids & {"content.financial_request", "content.confidentiality_pressure"}:
        actions.append("Confirm any payment or bank-detail change by phone using a previously known number.")
    if rule_ids & {"sender.brand_lookalike", "domain.newly_registered", "domain.no_mx"}:
        actions.append("Add the sending domain to the mail gateway block list.")

    if result.classification is Classification.SAFE and not actions:
        actions.append("No action required. Retain the analysis for reference.")
    else:
        actions.append("Record the indicators and link this message to an incident if related messages exist.")

    # Preserve order, drop duplicates.
    return list(dict.fromkeys(actions))
