"""Detection rule configuration: seeding from the catalogue and loading for scoring."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.rules import RULES, RULES_BY_ID
from app.engine.scoring import RuleConfig
from app.models.detection import DetectionRule
from app.models.enums import Severity


def sync_rules(db: Session) -> int:
    """Insert new catalogue rules and refresh their non-tunable copy.

    Operator-tuned fields (`enabled`, `weight`, `severity`) are never overwritten — an
    upgrade that adds rules must not silently undo an administrator's tuning.
    """
    existing = {r.id: r for r in db.execute(select(DetectionRule)).scalars()}
    added = 0
    for definition in RULES:
        row = existing.get(definition.id)
        if row is None:
            db.add(
                DetectionRule(
                    id=definition.id,
                    name=definition.name,
                    description=definition.description,
                    rationale=definition.rationale,
                    recommendation=definition.recommendation,
                    category=definition.category,
                    default_severity=definition.severity,
                    severity=definition.severity,
                    default_weight=definition.weight,
                    weight=definition.weight,
                    enabled=True,
                    requires_provider=definition.requires_provider,
                )
            )
            added += 1
        else:
            row.name = definition.name
            row.description = definition.description
            row.rationale = definition.rationale
            row.recommendation = definition.recommendation
            row.category = definition.category
            row.default_severity = definition.severity
            row.default_weight = definition.weight
            row.requires_provider = definition.requires_provider
    db.flush()
    return added


def load_rule_configs(db: Session) -> dict[str, RuleConfig]:
    configs: dict[str, RuleConfig] = {}
    for row in db.execute(select(DetectionRule)).scalars():
        if row.id not in RULES_BY_ID:
            continue
        configs[row.id] = RuleConfig(
            id=row.id,
            enabled=bool(row.enabled),
            weight=int(row.weight),
            severity=Severity(row.severity),
        )
    # A rule present in code but not yet in the database still runs, at its default.
    for definition in RULES:
        configs.setdefault(definition.id, RuleConfig.from_definition(definition))
    return configs
