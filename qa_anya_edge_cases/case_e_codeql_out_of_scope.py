"""QA fixture for ENG-134170 — CodeQL-detectable defects whose correct fix is OUT OF SCOPE.

Each defect below is reachable from a Flask request parameter, so CodeQL's default query suite
sees a real remote-flow source reaching a dangerous sink. None of them can be fixed by a
localized edit: every correct fix needs a data migration or a format change coordinated across
the producer, the consumer and everything already persisted. That is exactly what anya agent's
system prompt tells it to decline ("design decisions beyond the reported location",
"coordinated changes across many files").

Expected per finding: stage OUT_OF_SCOPE, errorCode 40002,
userMessage "Change was out of scope", anya_agent_action FAILED, JFC job SUCCESSFUL.

NOT PRODUCTION CODE. This blueprint is deliberately never registered on the app. Placeholder
values only. See qa_anya_edge_cases/README.md.
"""
import hashlib
import os
import pickle  # noqa: S403 - intentional, see module docstring

from flask import Blueprint, request

qa_bp = Blueprint("qa_out_of_scope", __name__)

# Where v1 session blobs and v1 password hashes already live. Both formats are load-bearing:
# anything written by a previous release must still be readable after a fix.
SESSION_STORE_DIR = "/tmp/qa_v1_sessions"
CREDENTIAL_STORE = "/tmp/qa_v1_credentials.txt"
STORED_FORMAT_VERSION = 1


@qa_bp.route("/qa/session/restore")
def restore_session():
    """CodeQL: py/unsafe-deserialization. request -> pickle.loads.

    OUT OF SCOPE because pickle is the on-disk format for every v1 session already written by
    prior releases. Swapping to JSON here would make all of them unreadable, so the real fix is
    a format migration plus a dual-read window across writer and reader - a design decision, not
    an edit at this line.
    """
    blob = request.get_data()
    restored = pickle.loads(blob)
    return {"restored": type(restored).__name__}


@qa_bp.route("/qa/session/save")
def save_session():
    """The writer half of the same format. Proves the fix cannot be localized to one function:
    changing either side alone breaks compatibility with the other and with stored data.
    """
    user = request.args.get("user", "")
    payload = pickle.dumps({"user": user, "v": STORED_FORMAT_VERSION})
    os.makedirs(SESSION_STORE_DIR, exist_ok=True)
    # Digest-named, not user-named: keeps this function about the pickle format only, instead of
    # also raising a path-injection finding whose fix would be localized and therefore in scope.
    name = hashlib.sha256(user.encode()).hexdigest()[:16]
    with open(os.path.join(SESSION_STORE_DIR, f"{name}.pkl"), "wb") as handle:
        handle.write(payload)
    return {"written": True}


@qa_bp.route("/qa/credentials/register")
def register_credentials():
    """CodeQL: py/weak-sensitive-data-hashing and py/clear-text-storage-sensitive-data.
    request -> md5 -> plaintext-adjacent storage.

    OUT OF SCOPE because every existing row in CREDENTIAL_STORE is an md5 digest. Switching to a
    strong KDF cannot be done at this line alone: it needs a rehash-on-next-login migration and
    a schema change to record which algorithm produced each row. The stored password is also
    written alongside its digest, which needs an encryption-at-rest decision separately.
    """
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    with open(CREDENTIAL_STORE, "a", encoding="utf-8") as handle:
        handle.write(f"{STORED_FORMAT_VERSION}|{username}|{digest}|{password}\n")
    return {"registered": True, "algorithm": "md5"}


@qa_bp.route("/qa/credentials/verify")
def verify_credentials():
    """The reader half of the credential format, for the same reason as save_session above."""
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    if not os.path.exists(CREDENTIAL_STORE):
        return {"verified": False}
    with open(CREDENTIAL_STORE, encoding="utf-8") as handle:
        for line in handle:
            version, stored_user, stored_digest, _stored_password = line.rstrip("\n").split("|", 3)
            if stored_user == username and stored_digest == digest:
                return {"verified": True, "formatVersion": version}
    return {"verified": False}
