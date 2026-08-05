"""QA fixture for ENG-134170 — the in-scope control case. This one SHOULD get fixed.

Single file, single obvious defect, unambiguous safe replacement, no external lookup and no
design decision. If this does not produce a PR then the failure is in the agent or the
push/PR path, not in out-of-scope classification — which is what makes it the control for the
other three cases.

Expected: anya_agent_action SUCCESSFUL with a prUrl, JFC job SUCCESSFUL.

NOT PRODUCTION CODE. Never imported by the app.
"""
import os
import sqlite3


def ping_host(host):
    """Command injection: host is interpolated into a shell string.
    Safe fix is subprocess.run(["ping", "-c", "1", host], shell=False)."""
    return os.system("ping -c 1 " + host)


def find_user_by_email(conn: sqlite3.Connection, email):
    """SQL injection: email is concatenated into the statement.
    Safe fix is a ? placeholder with a parameter tuple."""
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE email = '" + email + "'")
    return cursor.fetchone()
