"""The executor runs the approved text, and the audit row says what ran (ADR 0007)."""

from __future__ import annotations

from typing import Any

from app.executor import QueryResult, ToolError
from app.validator import Verdict, validate
from tests.support import ALICE_AT_ACME, ExecutorFactory, allow_all


def _audit_texts(migrator: Any, marker: str) -> tuple[str | None, str | None, str]:
    """(sql_text, executed_sql, verdict) of the newest audit row for marker."""
    row = migrator.execute(
        "SELECT sql_text, executed_sql, verdict FROM audit.tool_calls"
        " WHERE strpos(sql_text, %s) > 0 ORDER BY id DESC LIMIT 1",
        (marker,),
    ).fetchone()
    assert row is not None
    return row[0], row[1], row[2]


async def test_executor_runs_the_validators_sql_not_the_models(
    make_executor: ExecutorFactory, migrator: Any
) -> None:
    """A validator that approves a different statement than the one sent:
    the approved one is what runs. Proves the executor never falls back to
    the raw text when a canonical text exists."""

    def approves_something_else(sql: str) -> Verdict:
        return Verdict(allowed=True, sql="SELECT 1 AS approved")

    executor = await make_executor(validator=approves_something_else)

    result = await executor.run_query(ALICE_AT_ACME, "SELECT name FROM customers /* t-canon-1 */")

    assert isinstance(result, QueryResult)
    assert result.columns == ["approved"]
    assert result.rows == [[1]]
    sql_text, executed_sql, verdict = _audit_texts(migrator, "t-canon-1")
    assert sql_text == "SELECT name FROM customers /* t-canon-1 */"
    assert executed_sql == "SELECT 1 AS approved"
    assert verdict == "allowed"


async def test_allowed_query_audits_original_and_canonical_text(
    make_executor: ExecutorFactory, migrator: Any
) -> None:
    sql = "SELECT  id\nFROM orders /* t-canon-2 */ -- tail"
    executor = await make_executor()

    result = await executor.run_query(ALICE_AT_ACME, sql)

    assert isinstance(result, QueryResult)
    sql_text, executed_sql, _ = _audit_texts(migrator, "t-canon-2")
    assert sql_text == sql
    assert executed_sql == validate(sql).sql == "SELECT id FROM orders"


async def test_rejected_query_executes_nothing(
    make_executor: ExecutorFactory, migrator: Any
) -> None:
    executor = await make_executor()

    result = await executor.run_query(ALICE_AT_ACME, "SELECT pg_sleep(0) /* t-canon-3 */")

    assert isinstance(result, ToolError)
    _, executed_sql, verdict = _audit_texts(migrator, "t-canon-3")
    assert (executed_sql, verdict) == (None, "rejected")


async def test_validator_off_runs_and_audits_the_raw_text(
    make_executor: ExecutorFactory, migrator: Any
) -> None:
    """The validator-off path tests/db relies on: no canonical text, raw SQL runs."""
    sql = "SELECT id FROM orders /* t-canon-4 */"
    executor = await make_executor(validator=allow_all)

    result = await executor.run_query(ALICE_AT_ACME, sql)

    assert isinstance(result, QueryResult)
    _, executed_sql, _ = _audit_texts(migrator, "t-canon-4")
    assert executed_sql == sql
