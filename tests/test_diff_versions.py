"""Diff fidelity: versions that coexist, and versions the tool cannot order.

Two documented HIGH defects lived here. A tree can carry several versions of
one package at the same time (pnpm, monorepos); indexing by name alone folded
them into one row and hid the rest from the PR gate. And `compare` only knows
numeric triples, so a rewritten-but-equal version (1.0 -> 1.0.0) was reported
as a high-severity downgrade that failed `--fail-on high`.
"""

from sbomkit import diff as diffmod
from sbomkit.model import Component


def _comp(name, version, license_="MIT", direct=True):
    return Component(ecosystem="pypi", name=name, version=version,
                     license=license_, direct=direct)


def test_multi_version_tree_keeps_every_version():
    entries = diffmod.diff(
        [_comp("debug", "2.6.9")],
        [_comp("debug", "2.6.9"), _comp("debug", "4.3.4")],
    )
    added = [e for e in entries if e.kind == "added"]
    assert [e.new_version for e in added] == ["4.3.4"]


def test_multi_version_tree_reports_a_dropped_version():
    entries = diffmod.diff(
        [_comp("debug", "2.6.9"), _comp("debug", "4.3.4")],
        [_comp("debug", "4.3.4")],
    )
    removed = [e for e in entries if e.kind == "removed"]
    assert [e.old_version for e in removed] == ["2.6.9"]


def test_rewritten_equal_version_is_not_a_downgrade():
    entries = diffmod.diff([_comp("a", "1.0")], [_comp("a", "1.0.0")])
    assert [e.kind for e in entries] == ["changed"]
    assert entries[0].severity == "low"


def test_bump_is_one_entry_not_an_add_and_a_remove():
    entries = diffmod.diff([_comp("a", "1.0.0")], [_comp("a", "2.0.0")])
    assert [(e.kind, e.severity) for e in entries] == [("upgraded", "low")]


def test_real_downgrade_still_fails_the_gate():
    entries = diffmod.diff([_comp("a", "2.0.0")], [_comp("a", "1.0.0")])
    assert [(e.kind, e.severity) for e in entries] == [("downgraded", "high")]


def test_golang_module_paths_stay_case_sensitive():
    old = [Component(ecosystem="golang", name="x/Sirupsen/logrus",
                     version="1.0.0", license="MIT")]
    new = [Component(ecosystem="golang", name="x/sirupsen/logrus",
                     version="1.0.0", license="MIT")]
    assert sorted(e.kind for e in diffmod.diff(old, new)) == ["added", "removed"]