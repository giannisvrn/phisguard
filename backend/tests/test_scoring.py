"""Scoring engine: weighting, saturation, classification and confidence."""

from __future__ import annotations

import pathlib

import pytest

from app.analyzers.base import Signal
from app.engine.pipeline import run_pipeline
from app.engine.rules import RULES, RULES_BY_ID
from app.engine.scoring import RuleConfig, recommended_actions, score_signals
from app.models.enums import Classification, Severity

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "sample-emails"


def analyse(name: str):
    return run_pipeline(
        (SAMPLES / name).read_bytes(), enable_threat_intel=False, enable_dns=False
    ).score


# ------------------------------------------------------------------ catalogue
def test_rule_catalogue_is_well_formed():
    assert len(RULES) == len(RULES_BY_ID), "duplicate rule id in the catalogue"
    for rule in RULES:
        assert rule.id and "." in rule.id
        assert rule.name and rule.description and rule.recommendation
        assert 0 < rule.weight <= 60
        assert isinstance(rule.severity, Severity)


# ------------------------------------------------------------------ scoring maths
def test_no_signals_scores_zero_and_safe():
    result = score_signals([])
    assert result.risk_score == 0
    assert result.classification == Classification.SAFE
    assert result.severity == Severity.INFO


def test_score_is_bounded_and_saturates():
    everything = [Signal(rule.id, confidence=1.0) for rule in RULES]
    result = score_signals(everything)
    assert result.risk_score == 100
    assert result.raw_score > 100, "raw weight should exceed the normalised score"


def test_weight_is_approximately_the_rule_weight():
    # A single confident signal should contribute close to its catalogued weight.
    result = score_signals([Signal("auth.dmarc_fail", confidence=1.0)])
    assert 18 <= result.risk_score <= 20


def test_low_confidence_reduces_contribution():
    high = score_signals([Signal("auth.dmarc_fail", confidence=1.0)]).risk_score
    low = score_signals([Signal("auth.dmarc_fail", confidence=0.2)]).risk_score
    assert low < high


def test_severity_bands():
    assert Severity.from_score(0) == Severity.INFO
    assert Severity.from_score(19) == Severity.INFO
    assert Severity.from_score(20) == Severity.LOW
    assert Severity.from_score(40) == Severity.MEDIUM
    assert Severity.from_score(60) == Severity.HIGH
    assert Severity.from_score(80) == Severity.CRITICAL
    assert Severity.from_score(100) == Severity.CRITICAL


def test_disabled_rule_is_skipped():
    configs = {"auth.dmarc_fail": RuleConfig("auth.dmarc_fail", False, 20, Severity.HIGH)}
    result = score_signals([Signal("auth.dmarc_fail", confidence=1.0)], configs)
    assert result.risk_score == 0
    assert not result.findings
    assert result.skipped and result.skipped[0]["rule_id"] == "auth.dmarc_fail"


def test_custom_weight_is_honoured():
    configs = {"auth.dmarc_fail": RuleConfig("auth.dmarc_fail", True, 40, Severity.CRITICAL)}
    baseline = score_signals([Signal("auth.dmarc_fail", confidence=1.0)]).risk_score
    tuned = score_signals([Signal("auth.dmarc_fail", confidence=1.0)], configs)
    assert tuned.risk_score > baseline
    assert tuned.findings[0].severity == Severity.CRITICAL


def test_unknown_rule_id_is_skipped_not_fatal():
    result = score_signals([Signal("does.not.exist"), Signal("auth.dmarc_fail")])
    assert len(result.findings) == 1
    assert any(s["rule_id"] == "does.not.exist" for s in result.skipped)


def test_duplicate_rule_keeps_the_strongest_instance():
    result = score_signals(
        [Signal("url.ip_literal", confidence=0.3), Signal("url.ip_literal", confidence=1.0, intensity=2.0)]
    )
    assert len(result.findings) == 1
    assert result.findings[0].confidence == 1.0


def test_findings_are_ordered_by_severity_then_contribution():
    result = analyse("phishing-paypal.eml")
    ranks = [f.severity.rank for f in result.findings]
    assert ranks == sorted(ranks, reverse=True)


# ------------------------------------------------------------------ classification
def test_corroborating_signals_alone_never_convict():
    weak = [
        Signal("auth.spf_missing", confidence=1.0),
        Signal("auth.dkim_missing", confidence=1.0),
        Signal("auth.dmarc_missing", confidence=1.0),
        Signal("content.urgency_language", confidence=1.0),
        Signal("url.suspicious_tld", confidence=1.0),
        Signal("sender.return_path_mismatch", confidence=1.0),
        Signal("infra.no_received_headers", confidence=1.0),
    ]
    result = score_signals(weak)
    assert result.classification in (Classification.SAFE, Classification.SUSPICIOUS)
    assert result.classification is not Classification.PHISHING


def test_malware_evidence_classifies_as_malicious():
    result = score_signals(
        [Signal("attachment.executable", confidence=0.95), Signal("auth.dmarc_fail", confidence=0.9)]
    )
    assert result.classification == Classification.MALICIOUS


def test_reputation_hit_classifies_as_malicious():
    result = score_signals([Signal("reputation.malicious_url", confidence=0.98)])
    assert result.classification == Classification.MALICIOUS


def test_classification_is_not_a_restatement_of_the_score():
    # Two high findings across independent categories reach "phishing" well before the
    # score reaches the critical band — risk and classification answer different questions.
    result = score_signals(
        [Signal("auth.dmarc_fail", confidence=0.95), Signal("sender.reply_to_mismatch", confidence=0.9)]
    )
    assert result.classification == Classification.PHISHING
    assert result.severity is not Severity.CRITICAL


def test_confidence_is_independent_of_risk_score():
    strong = score_signals([Signal("reputation.malicious_url", confidence=0.98)])
    weak = score_signals([Signal("content.urgency_language", confidence=0.4)])
    assert strong.confidence > weak.confidence
    assert 0.0 < strong.confidence <= 1.0
    assert 0.0 < weak.confidence <= 1.0


def test_recommended_actions_are_specific_to_what_fired():
    phishing = recommended_actions(
        score_signals([Signal("content.credential_request"), Signal("auth.dmarc_fail"),
                       Signal("sender.reply_to_mismatch")])
    )
    assert any("credential" in a.lower() for a in phishing)
    clean = recommended_actions(score_signals([]))
    assert any("no action" in a.lower() for a in clean)


# ------------------------------------------------------------------ end-to-end calibration
@pytest.mark.parametrize(
    "sample,max_risk,expected_class",
    [
        ("benign-newsletter.eml", 19, Classification.SAFE),
        ("benign-work-email.eml", 19, Classification.SAFE),
    ],
)
def test_benign_samples_score_low(sample, max_risk, expected_class):
    result = analyse(sample)
    assert result.risk_score <= max_risk, [f.rule_id for f in result.findings]
    assert result.classification == expected_class


@pytest.mark.parametrize(
    "sample,min_risk",
    [("phishing-paypal.eml", 80), ("phishing-microsoft.eml", 80), ("phishing-docusign-attachment.eml", 80)],
)
def test_phishing_samples_score_critical(sample, min_risk):
    result = analyse(sample)
    assert result.risk_score >= min_risk
    assert result.severity == Severity.CRITICAL
    assert result.classification in (Classification.PHISHING, Classification.MALICIOUS)


def test_suspicious_samples_land_between():
    login = analyse("suspicious-login.eml")
    assert 15 <= login.risk_score < 60
    assert login.classification in (Classification.SUSPICIOUS, Classification.SAFE)

    invoice = analyse("suspicious-invoice.eml")
    assert invoice.risk_score >= 40
    assert invoice.classification in (Classification.SUSPICIOUS, Classification.PHISHING)


def test_every_finding_carries_evidence():
    result = analyse("phishing-paypal.eml")
    for finding in result.findings:
        assert finding.signal.evidence, f"{finding.rule_id} produced no evidence"
        for item in finding.signal.evidence:
            assert item.label and item.value


def test_scoring_is_deterministic():
    first = analyse("phishing-microsoft.eml")
    second = analyse("phishing-microsoft.eml")
    assert first.risk_score == second.risk_score
    assert first.classification == second.classification
    assert [f.rule_id for f in first.findings] == [f.rule_id for f in second.findings]
