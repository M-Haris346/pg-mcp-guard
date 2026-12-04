"""Execute what was approved (ADR 0007): the canonical SQL on an allowed verdict.

Pure tests, no database. tests/db/test_canonical_differential.py runs the same
queries on Postgres 18 and checks the canonical text returns the same rows.
"""

from __future__ import annotations

import pglast
import pytest

import app.validator as validator_module
from app.validator import Verdict, canonical_sql, validate
from tests.validator.corpus import Case, load_corpus

CORPUS = load_corpus()
ALLOWED = [c for c in CORPUS if c.verdict == "allow"]
REJECTED = [c for c in CORPUS if c.verdict == "reject"]

# Inputs where the text the model sends and the text that runs can look very
# different, while meaning the same statement. Each must be allowed.
TRICKY = {
    "comments": "SELECT id /* a */ FROM orders -- trailing\nWHERE status = 'paid' /* b */",
    "unicode_identifier": 'SELECT U&"\\0069d" FROM orders',
    "unicode_identifier_uescape": "SELECT U&\"!0069d\" UESCAPE '!' FROM orders",
    "dollar_quoted_literal": "SELECT id FROM orders WHERE status = $$paid$$",
    "tagged_dollar_quote": "SELECT id FROM orders WHERE status = $q$pa'id$q$",
    "escape_string": "SELECT id FROM orders WHERE status = E'pa\\x69d'",
    "unicode_string": "SELECT id FROM orders WHERE status = U&'pa\\0069d'",
    "quoted_identifiers": 'SELECT "id", "status" FROM "orders" AS "o"',
    "odd_whitespace": "SELECT\tid\r\n,\fstatus\nFROM\n\n orders",
    "nested_comment": "SELECT id /* outer /* inner */ still comment */ FROM orders",
}


def _tree(sql: str) -> pglast.ast.Node:
    statements = pglast.parse_sql(sql)
    assert len(statements) == 1
    node = statements[0].stmt
    assert node is not None
    return node


@pytest.mark.parametrize("case", ALLOWED, ids=[c.id for c in ALLOWED])
def test_allowed_corpus_entry_has_canonical_sql_with_the_same_tree(case: Case) -> None:
    verdict = validate(case.sql)

    assert verdict.allowed
    assert verdict.sql is not None
    assert _tree(verdict.sql) == _tree(case.sql)


@pytest.mark.parametrize("case", ALLOWED, ids=[c.id for c in ALLOWED])
def test_canonical_sql_is_a_fixed_point(case: Case) -> None:
    """Validating the canonical text allows it and prints it unchanged."""
    first = validate(case.sql)
    assert first.sql is not None

    second = validate(first.sql)

    assert second == Verdict(allowed=True, sql=first.sql)


@pytest.mark.parametrize("case", REJECTED, ids=[c.id for c in REJECTED])
def test_rejected_corpus_entry_has_no_sql(case: Case) -> None:
    verdict = validate(case.sql)

    assert not verdict.allowed
    assert verdict.sql is None


@pytest.mark.parametrize("sql", TRICKY.values(), ids=TRICKY.keys())
def test_tricky_input_is_allowed_and_normalised(sql: str) -> None:
    verdict = validate(sql)

    assert verdict.allowed, verdict.reason
    assert verdict.sql is not None
    assert _tree(verdict.sql) == _tree(sql)
    # Comments, U&, E'' and dollar quoting do not survive into what runs.
    for marker in ("/*", "--", "U&", "UESCAPE", "$$", "$q$", "E'"):
        assert marker not in verdict.sql


def test_comments_are_not_executed() -> None:
    verdict = validate("SELECT id FROM orders /* t-marker */ -- more")

    assert verdict.sql == "SELECT id FROM orders"


# --- mutation tests: break canonicalization, the query must be rejected -------


class _PrintsOtherSql:
    """A printer that returns a different, still valid, statement."""

    def __call__(self, node: object) -> str:
        return "SELECT 2"


class _PrintsTwoStatements:
    def __call__(self, node: object) -> str:
        return "SELECT 1; SELECT 2"


class _PrinterCrashes:
    def __call__(self, node: object) -> str:
        raise ValueError("printer bug")


@pytest.mark.parametrize(
    "printer",
    [_PrintsOtherSql, _PrintsTwoStatements, _PrinterCrashes],
    ids=["different_statement", "two_statements", "printer_crash"],
)
def test_broken_printer_rejects_instead_of_running_unchecked_text(
    monkeypatch: pytest.MonkeyPatch, printer: type
) -> None:
    monkeypatch.setattr(validator_module, "RawStream", printer)

    verdict = validate("SELECT 1")

    assert verdict == Verdict(allowed=False, reason="canonicalization_failed")


def test_canonical_sql_rejects_a_tree_that_does_not_round_trip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Called directly: a mismatch raises the rejection, never returns text."""
    monkeypatch.setattr(validator_module, "RawStream", _PrintsOtherSql)
    stmt = _tree("SELECT 1")
    assert isinstance(stmt, pglast.ast.SelectStmt)

    with pytest.raises(validator_module._Rejected) as rejected:
        canonical_sql(stmt)

    assert rejected.value.reason == "canonicalization_failed"
