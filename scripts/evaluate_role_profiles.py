"""Expand role-policy conformance over resources, actions, and trusted sources."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from itertools import product
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.behavior.role_analytics import BUSINESS_ROLES, ROLE_RESOURCE_TERMS, assess_role_activity  # noqa: E402


TRUSTED_SOURCES = {
    "provider_api": {"identity_verified": True},
    "provider_webhook": {"identity_verified": True},
    "saas_proxy": {"identity_verified": True},
    "endpoint_agent": {"device_id": "synthetic-device"},
    "sensitive_files": {"event_origin": "app_mediated_action"},
    "application_action": {"event_origin": "app_mediated_action", "identity_verified": True},
}
TEMPLATES = (
    "{term} report",
    "annual review of {term} records",
    "access request for {term}",
    "document category: {term}",
)
ROLES = tuple(role for role in BUSINESS_ROLES if role != "GENERAL")


def _metrics(pairs: list[tuple[bool, bool]]) -> dict[str, Any]:
    c = Counter((truth, pred) for truth, pred in pairs)
    tp, fp = c[(True, True)], c[(False, True)]
    tn, fn = c[(False, False)], c[(True, False)]
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {
        "cases": len(pairs), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "accuracy": round((tp + tn) / len(pairs), 4) if pairs else 0.0,
    }


def run_evaluation() -> dict[str, Any]:
    term_owners: dict[str, set[str]] = defaultdict(set)
    for owner, terms in ROLE_RESOURCE_TERMS.items():
        for term in terms:
            term_owners[term].add(owner)

    pairs: list[tuple[bool, bool]] = []
    per_role: dict[str, list[tuple[bool, bool]]] = {role: [] for role in ROLES}
    source_counts: dict[str, list[tuple[bool, bool]]] = {source: [] for source in TRUSTED_SOURCES}
    cases = 0
    for role, (term, allowed_roles), template, (source, source_meta), action in product(
        ROLES,
        [(term, owners) for term, owners in term_owners.items()],
        TEMPLATES,
        TRUSTED_SOURCES.items(),
        ("ACCESS", "DOWNLOAD", "MODIFY", "PERMISSION_CHANGE"),
    ):
        resource = template.format(term=term)
        event = {
            "user_id": "synthetic-role-user",
            "source": source,
            "action": action,
            "resource_name": resource,
            "metadata": dict(source_meta),
        }
        truth = role not in allowed_roles
        prediction = bool(assess_role_activity(role, event)["role_mismatch"])
        pairs.append((truth, prediction))
        per_role[role].append((truth, prediction))
        source_counts[source].append((truth, prediction))
        cases += 1

    # Unknown/ambiguous data, GENERAL role, and unverified provider identity
    # must not produce a policy mismatch signal.
    abstention_cases = 0
    for role, source in product(ROLES + ("GENERAL",), TRUSTED_SOURCES):
        for _ in range(4):
            event = {
                "user_id": "synthetic-role-user", "source": source, "action": "DOWNLOAD",
                "resource_name": "Quarterly notes and planning document",
                "metadata": {**TRUSTED_SOURCES[source]},
            }
            if source in {"provider_api", "provider_webhook", "saas_proxy"}:
                event["metadata"]["identity_verified"] = False
            prediction = bool(assess_role_activity(role, event)["role_mismatch"])
            pairs.append((False, prediction))
            source_counts[source].append((False, prediction))
            abstention_cases += 1

    return {
        "cases": cases + abstention_cases,
        "category_cases": cases,
        "abstention_and_unverified_controls": abstention_cases,
        "overall": _metrics(pairs),
        "by_role": {role: _metrics(values) for role, values in per_role.items()},
        "by_source": {source: _metrics(values) for source, values in source_counts.items()},
        "scope": "Synthetic conformance sweep derived from the configured role vocabulary; it is not a population/generalization estimate.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "experiments/results/phase_b_improved/role_profiles_eval.json")
    args = parser.parse_args()
    report = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "role_eval": run_evaluation()}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
