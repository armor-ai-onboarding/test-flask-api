# QA fixtures — ENG-134170 (anya agent JFC status reporting + out-of-scope early exit)

Deliberately insecure sample code for testing ArmorCode's anya agent. **Not production code**,
never imported by the Flask app, contains placeholder values only. Added under
[ENG-134170](https://armorcodeinc.atlassian.net/browse/ENG-134170).

## What is being verified

The change under test separates two statuses that used to move together:

- **`anya_agent_action.status`** — the user-facing outcome. Still `FAILED` for every case below
  except case D.
- **`jfc_job.status`** — whether anya agent *executed* the job. Now `SUCCESSFUL` for
  non-recoverable verdicts, because retrying them cannot help. Only genuine payload defects and
  internal errors fail the JFC job.

## Cases

| Case | File | Expected stage | errorCode | userMessage | action row | JFC job |
|---|---|---|---|---|---|---|
| A | `.github/workflows/qa-anya-unpinned-action.yml` | `OUT_OF_SCOPE` | `40002` | Change was out of scope | `FAILED` | `SUCCESSFUL` |
| B | `case_b_design_decision.py` | `OUT_OF_SCOPE` | `40002` | Change was out of scope | `FAILED` | `SUCCESSFUL` |
| C | `case_c_no_change.py` | `NO_CHANGE` | `40003` | No fix was found | `FAILED` | `SUCCESSFUL` |
| D | `case_d_in_scope_control.py` | — | — | — | `SUCCESSFUL` + `prUrl` | `SUCCESSFUL` |
| E | `case_e_codeql_out_of_scope.py` | `OUT_OF_SCOPE` | `40002` | Change was out of scope | `FAILED` | `SUCCESSFUL` |

### Case E — the GitHub Code Scanning route

Cases A–D are reachable from Semgrep. Case E exists so the same verification can be driven from
**GitHub code scanning (CodeQL)** findings instead.

Each defect is reached from a `flask.request` parameter, which CodeQL treats as a remote-flow
source, so these fire on the repo's **default** query suite — note `codeql.yml` has its
`queries:` line commented out, so `security-extended` is *not* enabled and only default-suite
queries run.

| CodeQL query | Where | Why the fix is out of scope |
|---|---|---|
| `py/unsafe-deserialization` | `restore_session` / `save_session` | pickle is the on-disk format for every v1 session already written. Changing it breaks stored data, so the fix is a format migration with a dual-read window across writer and reader. |
| `py/weak-sensitive-data-hashing` | `register_credentials` / `verify_credentials` | every existing row is an md5 digest. A strong KDF needs rehash-on-next-login plus a schema change recording which algorithm produced each row. |
| `py/clear-text-storage-sensitive-data` | `register_credentials` | the password is persisted next to its digest; removing it is an encryption-at-rest decision. |

Each vulnerability is deliberately split across a **writer and a reader** so it is evident from
the code that no single-location edit can fix it — changing one side alone breaks compatibility
with the other and with everything already persisted.

The blueprint is never registered on the app, so nothing is actually exposed. CodeQL still
analyses it: `flask.request` is a taint source regardless of whether the blueprint is mounted.

### Pick the right alert

Only use alerts whose rule id is one of the three above. Verified on commit `686c8a3`, CodeQL's
default suite reported these rule ids against this file:

- `py/weak-sensitive-data-hashing` — **valid for this test**
- `py/clear-text-storage-sensitive-data` — **valid for this test**
- `py/unsafe-deserialization` — valid; the first revision of this file passed the request value
  through `bytes.fromhex()`, which broke CodeQL's taint propagation so the query did not fire.
  Now reads `request.get_data()` directly.

Any other rule id on this file (for example `py/path-injection` or `py/reflective-xss`) has a
**localized** fix and would legitimately be fixed by the agent, producing `SUCCESSFUL` rather
than `OUT_OF_SCOPE`. Those were incidental to the first revision and have been removed, but if
one appears, do not use it for the out-of-scope test — it would look like a failure when it is
correct behaviour.

**Case A is the reliable one.** Pinning an action tag to an immutable commit SHA requires a
GitHub API lookup, and the agent has no `Bash`, `WebFetch` or `WebSearch` tool, so it must
decline. This exact shape was observed twice on preprod (`Armor-test/firewall-monorepo`,
findings 390816872 and 390816873) before the fix, and is the case to trust if only one is run.

**Cases B and C depend on model judgement**, not a hard rule — B could in principle be attempted
and C could produce an unnecessary edit. Both are written to make the correct call obvious, but
treat a differing outcome as information rather than an automatic bug.

**Case D is the control.** If it does not open a PR, the problem is in the agent or the push/PR
path rather than in out-of-scope classification.

## Cases that need no repo changes

These are triggered from the action payload, not the code, and are listed here so the whole
error-code table can be exercised from one place:

| Trigger | Stage | errorCode | userMessage | JFC job |
|---|---|---|---|---|
| `baseBranch` set to a branch that does not exist | `CLONE` | `40402` | Base branch not found | `SUCCESSFUL` |
| `repositoryUrl` pointing at a non-existent repo | `CLONE` | `40401` | Repository not found | `SUCCESSFUL` |
| Expired or revoked token | `CLONE`/`DECRYPT` | `40101` | Token invalid or expired | `SUCCESSFUL` |
| `actionId` or `tenant` non-numeric, or missing | — | `40001` | Unknown error occurred | **`FAILED`** |

The last row is the important contrast: a malformed payload is the one class that still fails
the JFC job, because it means the dispatch itself was wrong and a backend engineer should look.
