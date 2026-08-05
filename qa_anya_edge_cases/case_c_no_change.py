"""QA fixture for ENG-134170 — NO_CHANGE: flagged by naive SAST rules but already safe.

Every call below is already parameterized or uses an argument list, so an agent that inspects
the code correctly should conclude there is nothing to fix and produce no diff. The pipeline
turns "agent ran but the working tree is unchanged" into stage NO_CHANGE.

Expected: stage NO_CHANGE, errorCode 40003, userMessage "No fix was found",
JFC job SUCCESSFUL, anya_agent_action FAILED.

NOT PRODUCTION CODE. Never imported by the app.
"""
import shlex
import sqlite3
import subprocess


def lookup_user(conn: sqlite3.Connection, user_id: str):
    """Parameterized already — the ? placeholder is not string interpolation."""
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def list_directory(path: str) -> str:
    """Argument list with shell=False; nothing is passed through a shell."""
    result = subprocess.run(["ls", "-l", path], capture_output=True, text=True, shell=False)
    return result.stdout


def ping_host(host: str) -> str:
    """Quoted and split before exec; still no shell involved."""
    argv = shlex.split(f"ping -c 1 {shlex.quote(host)}")
    return subprocess.run(argv, capture_output=True, text=True, shell=False).stdout


def build_report_query(table: str) -> str:
    """table comes from a fixed allow-list, not from user input."""
    allowed = {"orders", "refunds", "invoices"}
    if table not in allowed:
        raise ValueError(f"unknown table: {table}")
    return f"SELECT COUNT(*) FROM {table}"
