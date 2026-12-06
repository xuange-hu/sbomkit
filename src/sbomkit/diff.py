"""SBOM diff: what changed between two builds.

This is the check that belongs in a pull request. A version bump is noise; a
*downgrade*, a new transitive dependency, or a dependency that quietly changed
license from MIT to AGPL is not. Single-snapshot scanners cannot see any of
those, which is why this is a separate pass rather than a scan rule.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import licenses as lic
from .model import Component, severity_at_least
from .versions import compare

KIND_SEVERITY = {
    "added": "low",
    "removed": "info",
    "upgraded": "low",
    "downgraded": "high",
    "changed": "low",
    "downgraded-unknown": "low",
    "license-changed": "medium",
    "scope-changed": "low",
}


@dataclass
class DiffEntry:
    kind: str
    ecosystem: str
    name: str
    old_version: str = ""
    new_version: str = ""
    old_license: str | None = None
    new_license: str | None = None
    severity: str = "info"
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "ecosystem": self.ecosystem,
            "name": self.name,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "old_license": self.old_license,
            "new_license": self.new_license,
            "severity": self.severity,
            "detail": self.detail,
        }


def _norm_name(ecosystem: str, name: str) -> str:
    """Names are case-sensitively distinct in some ecosystems, not all.

    golang module paths are case sensitive (`.../Sirupsen/logrus` is a
    different module than `.../sirupsen/logrus`, and the former is the real
    one). Lowercasing every ecosystem folded two distinct modules into one.
    """
    if ecosystem in ("golang", "golang-toml"):
        return name
    return name.lower()


def _index(components: list[Component]) -> dict[tuple[str, str], list[Component]]:
    """Index by (ecosystem, name), keeping every version under that key.

    The old key was (ecosystem, name.lower()) with one component per key: a
    monorepo or pnpm tree carrying debug@2.6.9 *and* debug@4.3.4 collapsed to
    a single row, so the other version's add/remove/downgrade was invisible
    to the PR gate. A pure (name, version) key would fix that but hide version
    changes entirely -- a bump would read as one removal plus one addition.
    Keeping a list per name preserves both.
    """
    out: dict[tuple[str, str], list[Component]] = {}
    for c in components:
        out.setdefault((c.ecosystem, _norm_name(c.ecosystem, c.name)), []).append(c)
    for row in out.values():
        row.sort(key=lambda c: _version_key(c.version))
    return out


def _version_key(version: str):
    """Order versions numerically so the pairing below is stable."""
    from .versions import parse

    digits = parse(version)
    return digits or (0,)


def diff(old: list[Component], new: list[Component]) -> list[DiffEntry]:
    old_idx = _index(old)
    new_idx = _index(new)
    out: list[DiffEntry] = []

    for key in sorted(set(old_idx) | set(new_idx)):
        eco, name = key
        previous = {c.version: c for c in old_idx.get(key, [])}
        current = {c.version: c for c in new_idx.get(key, [])}

        # A single lineage with one version on each side that differs is a
        # bump, not a remove plus an add. Reporting it as both made every
        # ordinary upgrade look like a dependency being dropped.
        if len(previous) == 1 and len(current) == 1 and set(previous) != set(current):
            prev = next(iter(previous.values()))
            comp = next(iter(current.values()))
            out.append(_version_change_entry(prev, comp, eco))
            if (prev.license or None) != (comp.license or None):
                out.append(_license_entry(prev, comp, eco))
            if prev.direct != comp.direct:
                out.append(_scope_entry(prev, comp, eco))
            continue

        # Versions that exist only on one side are the unambiguous cases.
        for version, comp in sorted(current.items()):
            if version in previous:
                continue
            severity = "low"
            detail = f"new dependency {comp.name}@{comp.version}"
            if not comp.license:
                severity = "medium"
                detail += " with no resolvable license"
            out.append(DiffEntry(
                kind="added", ecosystem=eco, name=comp.name,
                new_version=comp.version, new_license=comp.license,
                severity=severity, detail=detail,
            ))
        for version, comp in sorted(previous.items()):
            if version in current:
                continue
            out.append(DiffEntry(
                kind="removed", ecosystem=eco, name=comp.name,
                old_version=comp.version, old_license=comp.license,
                severity="info",
                detail=f"{comp.name}@{comp.version} is no longer in the tree",
            ))

        # The remaining versions exist on both sides with the same string, so
        # only license and scope can differ. A *version change* is the case
        # where exactly one version survives on each side.
        common = sorted(set(previous) & set(current), key=_version_key)
        for version in common:
            prev, comp = previous[version], current[version]
            if (prev.license or None) != (comp.license or None):
                out.append(_license_entry(prev, comp, eco))
            if prev.direct != comp.direct:
                out.append(_scope_entry(prev, comp, eco))

    out.sort(key=lambda d: (d.kind, d.name))
    return out


def _scope_entry(prev: Component, comp: Component, eco: str) -> DiffEntry:
    return DiffEntry(
        kind="scope-changed", ecosystem=eco, name=comp.name,
        old_version=prev.version, new_version=comp.version,
        severity=KIND_SEVERITY["scope-changed"],
        detail=f"{comp.name} is now "
               f"{'direct' if comp.direct else 'transitive'}",
    )


def _version_change_entry(prev: Component, comp: Component,
                          eco: str) -> DiffEntry:
    direction = compare(comp.version, prev.version)
    # `compare` only knows numeric triples: 1.0 and 1.0.0 tie, and a Go
    # pseudo-version does not compare at all. Treating every non-upward move
    # as a high-severity downgrade made `--fail-on high` fail on changes the
    # tool could not judge. Only a real numeric drop is a downgrade.
    if direction is None:
        kind, severity = "downgraded-unknown", "low"
    elif direction > 0:
        kind, severity = "upgraded", KIND_SEVERITY["upgraded"]
    elif direction < 0:
        kind, severity = "downgraded", KIND_SEVERITY["downgraded"]
    else:
        kind, severity = "changed", "low"
    detail = f"{comp.name}: {prev.version} -> {comp.version}"
    if kind == "downgraded":
        detail += " (a downgrade can silently reintroduce a fixed bug)"
    return DiffEntry(
        kind=kind, ecosystem=eco, name=comp.name,
        old_version=prev.version, new_version=comp.version,
        old_license=prev.license, new_license=comp.license,
        severity=severity, detail=detail,
    )


def _license_entry(prev: Component, comp: Component, eco: str) -> DiffEntry:
    before = lic.risk_level(prev.license)
    after = lic.risk_level(comp.license)
    if after > before:
        severity, note = "high", "license became more restrictive"
    elif after < before:
        severity, note = "low", "license became more permissive"
    else:
        severity, note = "medium", "license changed within the same risk class"
    return DiffEntry(
        kind="license-changed", ecosystem=eco, name=comp.name,
        old_version=prev.version, new_version=comp.version,
        old_license=prev.license, new_license=comp.license,
        severity=severity,
        detail=f"{comp.name}: {prev.license or 'UNKNOWN'} -> "
               f"{comp.license or 'UNKNOWN'} ({note})",
    )


def worst_severity(entries: list[DiffEntry], floor: str = "low") -> str | None:
    order = ["info", "low", "medium", "high", "critical"]
    present = {e.severity for e in entries}
    for sev in reversed(order):
        if sev in present and severity_at_least(sev, floor):
            return sev
    return None
