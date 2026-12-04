# ADR 0007: Execute the approved tree, not the text the model sent

Status: accepted (post-release review fix)

## Context

Until this change the executor validated the model's SQL with pglast and then sent the **original
string** to Postgres. That string is parsed twice: once by pglast (the guard) and once by the
server (the executor). ADR 0003 argued the two cannot disagree because both are libpg_query at
the same major version (18.6). That narrows the gap; it does not close it:

- pglast and the server can drift (a patch release, a different build, a setting that changes
  lexing such as `standard_conforming_strings` or `backslash_quote`);
- the guard approves a *tree* and the executor forwards *bytes*. Any difference in how those bytes
  are read is a way for an approved query and an executed query to be different queries.

This is the same class of bug as JSON tool-call smuggling in agent gateways (a guard parses one
copy of a duplicated key, the server keeps another) and HTTP request smuggling before it. An
outside review of this repository pointed out the gap, with the fix that works for JSON: parse
once at the guard, then forward a re-serialized object.

## Decision

`validate()` returns, on every allowed verdict, `Verdict.sql`: the approved `SelectStmt` printed
back to SQL by pglast's printer (`RawStream`). Before returning it, the validator parses the
printed text again and requires exactly one statement whose tree **equals** the approved tree
(pglast node equality ignores source positions). A printer error, a second statement or any
difference rejects the query with `canonicalization_failed`. The executor runs `Verdict.sql`.

What changes for the text that reaches Postgres:

- comments are gone (`/* … */`, `--`, nested comments);
- `U&""` identifiers, `U&''`, `E''` and dollar-quoted strings are printed in one plain form;
- whitespace, keyword case and casts are normalized.

The audit row keeps `sql_text` (what the model sent: forensics, the exact attempt) and adds
`executed_sql` (what the reader connection was sent), migration `008_audit_executed_sql.sql`.

The validator-off path is unchanged on purpose: a test stub returns `Verdict(allowed=True)` with
no `sql`, and the executor then sends the raw text, so `tests/db` and the validator-off executor
tests still show what the database does on its own.

## Consequences

- The remaining parser differential is pglast's printer output against the server's parser. That
  surface is pglast's own canonical form, not whatever the model chose to send.
- The database is still the first layer. This change makes the second layer approve and execute
  the same statement; it does not make the database rely on it.
- A printer bug now shows up as a rejection (fail closed), not as a different query running.
- Error positions reported by Postgres refer to the canonical text, not the model's text.

## Tests

- `tests/validator/test_canonical.py` (pure): every allowed corpus entry has canonical SQL with
  the same tree, the canonical text is a fixed point of `validate()`, rejected entries carry no
  SQL, ten tricky spellings (comments, `U&`, `UESCAPE`, dollar quotes, `E''`, odd whitespace) are
  normalized, and mutation tests replace the printer (different statement, two statements, crash):
  each one rejects with `canonicalization_failed`.
- `tests/db/test_canonical_differential.py` (Postgres 18.6, as `mcp_reader`): for every allowed
  corpus entry and every tricky spelling, the original and the canonical text return the same
  columns and rows in one transaction, or the database refuses both.
- `tests/executor/test_canonical.py`: a validator that approves a different statement than the
  one sent shows that the approved one runs; the audit row records both texts; rejected calls
  execute nothing; the validator-off path runs and audits the raw text.
