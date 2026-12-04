-- 008: record the SQL that actually ran (ADR 0007).
--
-- run_query no longer executes the string the model sent. It executes the
-- validator's canonical text: the approved parse tree printed back to SQL.
-- sql_text keeps what was asked (forensics: comments, the exact attempt);
-- executed_sql records what the reader connection was sent. NULL when nothing
-- ran (rejected calls, catalog tools).
--
-- mcp_auditor's table-level INSERT grant (005) covers the new column.

ALTER TABLE audit.tool_calls ADD COLUMN executed_sql text;
