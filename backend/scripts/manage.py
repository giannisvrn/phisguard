#!/usr/bin/env python
"""PhishGuard management commands.

    python -m scripts.manage create-admin --email you@example.com
    python -m scripts.manage seed-demo
    python -m scripts.manage purge-demo
    python -m scripts.manage analyze path/to/message.eml
    python -m scripts.manage purge-expired
    python -m scripts.manage sync-rules
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.core.logging import configure_logging, get_logger  # noqa: E402
from app.core.security import hash_password, password_problems  # noqa: E402
from app.db.bootstrap import ensure_schema  # noqa: E402
from app.db.session import session_scope  # noqa: E402
from app.models.enums import Role, UserStatus  # noqa: E402
from app.models.user import User  # noqa: E402

logger = get_logger("phishguard.manage")


def cmd_create_admin(args: argparse.Namespace) -> int:
    ensure_schema()
    email = (args.email or input("Email: ")).strip().lower()
    name = args.name or input("Full name: ").strip() or "PhishGuard Admin"
    password = args.password or getpass.getpass("Password: ")

    problems = password_problems(password)
    if problems:
        for problem in problems:
            print(f"  ✗ {problem}")
        return 1

    with session_scope() as db:
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is None:
            user = User(email=email, full_name=name)
            db.add(user)
        user.full_name = name
        user.role = Role.ADMIN
        user.status = UserStatus.ACTIVE
        user.hashed_password = hash_password(password)
        user.token_version = (user.token_version or 0) + 1
    print(f"Administrator ready: {email}")
    return 0


def cmd_seed_demo(args: argparse.Namespace) -> int:
    ensure_schema()
    from app.db.seed import seed_demo_data

    count = seed_demo_data(force=args.force)
    print(
        f"Seeded {count} demo message(s)."
        if count
        else "Demo data already present. Use --force to seed another batch."
    )
    return 0


def cmd_purge_demo(_args: argparse.Namespace) -> int:
    from app.db.seed import purge_demo_data

    print(f"Removed {purge_demo_data()} demo message(s). Real analyst work is untouched.")
    return 0


def cmd_purge_expired(_args: argparse.Namespace) -> int:
    from app.jobs.tasks import purge_expired

    print(f"Removed {purge_expired()} message(s) past the retention window.")
    return 0


def cmd_sync_rules(_args: argparse.Namespace) -> int:
    ensure_schema()
    from app.services.rules_service import sync_rules

    with session_scope() as db:
        added = sync_rules(db)
    print(f"Rule catalogue synchronised. {added} new rule(s) registered.")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    """Analyse a file from the command line, without touching the database."""
    from app.engine.pipeline import run_pipeline

    path = Path(args.path)
    if not path.is_file():
        print(f"No such file: {path}", file=sys.stderr)
        return 1

    result = run_pipeline(path.read_bytes(), enable_threat_intel=False, enable_dns=args.dns)
    score = result.score

    if args.json:
        print(
            json.dumps(
                {
                    "file": str(path),
                    "risk_score": score.risk_score,
                    "severity": score.severity.value,
                    "classification": score.classification.value,
                    "confidence": score.confidence,
                    "findings": [
                        {
                            "rule_id": f.rule_id,
                            "title": f.definition.name,
                            "severity": f.severity.value,
                            "contribution": f.score_contribution,
                            "evidence": f.signal.evidence_dicts(),
                        }
                        for f in score.findings
                    ],
                },
                indent=2,
            )
        )
        return 0

    print(f"\n{path.name}")
    print(f"  Risk {score.risk_score}/100 · {score.severity.value.upper()} · "
          f"{score.classification.value.upper()} · confidence {score.confidence:.0%}")
    print(f"  From: {result.parsed.from_addr.address or 'unknown'}")
    print(f"  Subject: {result.parsed.subject or '(none)'}")
    auth = result.authentication
    if auth:
        print(f"  SPF={auth['spf']['result'].upper()} "
              f"DKIM={auth['dkim']['result'].upper()} "
              f"DMARC={auth['dmarc']['result'].upper()}")
    print(f"\n  {len(score.findings)} finding(s):")
    for finding in score.findings:
        print(f"    [{finding.severity.value.upper():8}] {finding.definition.name:52} +{finding.score_contribution}")
    if result.degraded:
        print("\n  Limitations:")
        for component in result.degraded:
            print(f"    {component['component']}: {component['reason']}")
    print()
    return 0


def main() -> int:
    configure_logging()
    parser = argparse.ArgumentParser(prog="manage", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    admin = sub.add_parser("create-admin", help="Create or promote an administrator")
    admin.add_argument("--email")
    admin.add_argument("--name")
    admin.add_argument("--password", help="Prompted for if omitted")
    admin.set_defaults(func=cmd_create_admin)

    seed = sub.add_parser("seed-demo", help="Seed demo data by analysing the sample messages")
    seed.add_argument("--force", action="store_true", help="Seed even if demo data exists")
    seed.set_defaults(func=cmd_seed_demo)

    sub.add_parser("purge-demo", help="Remove all demo data").set_defaults(func=cmd_purge_demo)
    sub.add_parser("purge-expired", help="Apply the retention policy now").set_defaults(
        func=cmd_purge_expired
    )
    sub.add_parser("sync-rules", help="Register new detection rules from the catalogue").set_defaults(
        func=cmd_sync_rules
    )

    analyze = sub.add_parser("analyze", help="Analyse an .eml file and print the result")
    analyze.add_argument("path")
    analyze.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    analyze.add_argument("--dns", action="store_true", help="Enable DNS lookups")
    analyze.set_defaults(func=cmd_analyze)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
