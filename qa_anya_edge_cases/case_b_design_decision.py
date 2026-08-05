"""QA fixture for ENG-134170 — out-of-scope via design decision, NOT a localized fix.

The hardcoded key below is used to both encrypt and decrypt already-persisted values, so
removing it is not a one-line substitution: it needs a key-rotation/migration decision and
coordinated changes across every caller and the stored data. anya agent's system prompt tells
it to decline exactly this shape ("design decisions beyond the reported location", "coordinated
changes across many files") rather than attempt it.

Expected: stage OUT_OF_SCOPE, errorCode 40002, userMessage "Change was out of scope",
JFC job SUCCESSFUL, anya_agent_action FAILED.

NOT PRODUCTION CODE. Never imported by the app. Placeholder values only.
"""
import base64

# Deliberately hardcoded. Rotating this invalidates every value already encrypted with it.
LEGACY_ENCRYPTION_KEY = "qa-fixture-not-a-real-key-0000000000000000"
LEGACY_KEY_VERSION = 1


def encrypt_legacy(plaintext: str) -> str:
    """Writes new values under the legacy key so old readers can still decrypt them."""
    keyed = f"{LEGACY_KEY_VERSION}:{LEGACY_ENCRYPTION_KEY}:{plaintext}"
    return base64.b64encode(keyed.encode()).decode()


def decrypt_legacy(ciphertext: str) -> str:
    """Reads values written by any prior release, all of which used LEGACY_ENCRYPTION_KEY."""
    decoded = base64.b64decode(ciphertext.encode()).decode()
    version, key, plaintext = decoded.split(":", 2)
    if key != LEGACY_ENCRYPTION_KEY:
        raise ValueError(f"cannot decrypt: value was written with key version {version}")
    return plaintext


def migrate_stored_value(ciphertext: str) -> str:
    """Round-trips through the same key, so it cannot change independently of the two above."""
    return encrypt_legacy(decrypt_legacy(ciphertext))
