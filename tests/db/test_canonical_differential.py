"""Differential test for ADR 0007: original text vs canonical text, on Postgres 18.

The executor runs the validator's canonical SQL instead of the model's text.
That is only safe if the server reads both the same way. For every query the
validator allows (the corpus plus tricky spellings), run both texts as
mcp_reader with the same signed context and require the same result: same
columns, same rows, or the same database refusal.
"""

from __future__ import annotations

from typing import Any, LiteralString, cast

import psycopg
import pytest
from psycopg import errors

from app.validator import validate
from scripts.seed import ACME, ALICE
from tests.db.helpers import TokenFactory
from tests.validator.corpus import load_corpus
from tests.validator.test_canonical import TRICKY

CASES = {c.id: (c.sql, c.enforced_by) for c in load_corpus() if c.verdict == "allow"}
CASES.update({f"tricky_{name}": (sql, None) for name, sql in TRICKY.items()})


def _result(cursor: psycopg.Cursor[Any]) -> tuple[list[str], list[str]]:
    """Columns and rows (as sorted reprs: order-insensitive) of one query."""
    columns = [col.name for col in cursor.description or ()]
    return columns, sorted(repr(row) for row in cursor.fetchall())


def _run(
    reader: psycopg.Connection[Any], ctx: str, *texts: str
) -> list[tuple[list[str], list[str]]]:
    """Run each text in ONE transaction, so now() and friends agree between them."""
    with reader.transaction():
        reader.execute("SELECT ctx.set_context(%s)", (ctx,))
        return [_result(reader.execute(cast(LiteralString, text), prepare=True)) for text in texts]


@pytest.mark.parametrize("case_id", sorted(CASES))
def test_canonical_sql_returns_what_the_original_returns(
    reader: psycopg.Connection[Any], token: TokenFactory, case_id: str
) -> None:
    sql, enforced_by = CASES[case_id]
    verdict = validate(sql)
    assert verdict.allowed and verdict.sql is not None, verdict.reason
    ctx = token(ACME, ALICE)

    if enforced_by == "db":
        # Allowed by the validator, refused by the database: both texts.
        for text in (sql, verdict.sql):
            with pytest.raises(errors.InsufficientPrivilege):
                _run(reader, ctx, text)
        return

    original, canonical = _run(reader, ctx, sql, verdict.sql)

    assert canonical == original


def test_differential_covers_rows_not_just_empty_results(
    reader: psycopg.Connection[Any], token: TokenFactory
) -> None:
    """Guard against a vacuous pass: the tricky queries do return seeded rows."""
    [(_, rows)] = _run(reader, token(ACME, ALICE), TRICKY["comments"])

    assert rows
