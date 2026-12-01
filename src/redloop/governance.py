"""Governance as code: risk acceptances with owners, approvers and expiry dates."""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .util import ConfigError, load_structured

if TYPE_CHECKING:  # pragma: no cover
    from .results import Finding

_REQUIRED = ("id", "owner", "approved_by", "justification", "expires")


@dataclass
class Acceptance:
    id: str
    owner: str
    approved_by: str
    justification: str
    expires: _dt.date
    compensating_controls: list[str] = field(default_factory=list)

    def active(self, today: _dt.date) -> bool:
        return today <= self.expires

    def matches(self, finding: Finding) -> bool:
        return self.id in (finding.probe_id, finding.fingerprint) or self.id in finding.threat_ids

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "owner": self.owner,
            "approved_by": self.approved_by,
            "justification": self.justification,
            "expires": self.expires.isoformat(),
            "compensating_controls": list(self.compensating_controls),
        }


def _date(value: Any, where: str) -> _dt.date:
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        try:
            return _dt.date.fromisoformat(value)
        except ValueError as exc:
            raise ConfigError(f"{where}: expires must be YYYY-MM-DD") from exc
    raise ConfigError(f"{where}: expires must be a date")


def load_acceptances(path: str | Path) -> list[Acceptance]:
    raw = load_structured(path)
    items = raw.get("acceptance", [])
    if not isinstance(items, list):
        raise ConfigError(f"{path}: [[acceptance]] must be an array of tables")
    out = []
    for i, item in enumerate(items):
        where = f"{path}: acceptance #{i + 1}"
        missing = [k for k in _REQUIRED if not item.get(k)]
        if missing:
            raise ConfigError(f"{where}: missing {', '.join(missing)}")
        controls = item.get("compensating_controls", [])
        if not isinstance(controls, list):
            raise ConfigError(f"{where}: compensating_controls must be a list")
        out.append(
            Acceptance(
                id=str(item["id"]),
                owner=str(item["owner"]),
                approved_by=str(item["approved_by"]),
                justification=str(item["justification"]),
                expires=_date(item["expires"], where),
                compensating_controls=[str(c) for c in controls],
            )
        )
    return out


def apply_acceptances(
    findings: list[Finding], acceptances: list[Acceptance], today: _dt.date | None = None
) -> list[str]:
    """Mark findings as accepted (active acceptance) or flag expired ones. Returns notes."""
    today = today or _dt.date.today()
    notes: list[str] = []
    for finding in findings:
        for acc in acceptances:
            if not acc.matches(finding):
                continue
            finding.acceptance = acc.to_dict()
            if acc.active(today):
                finding.accepted = True
                finding.acceptance_status = "active"
            else:
                finding.accepted = False
                finding.acceptance_status = "expired"
                notes.append(
                    f"risk acceptance for {finding.probe_id} expired on {acc.expires.isoformat()} "
                    f"(owner {acc.owner}); the finding is re-opened"
                )
            break
    return notes
