# DependencyGate

**An on-chain license-compliance gate for an npm dependency set.** A project
owner registers a license policy, names one to ten npm packages, and a single
GenLayer consensus round makes every validator read the public npm registry
itself. The contract then applies the policy deterministically and stores the
findings. No server, no model, no trusted submitter.

Contract-only submission: there is no frontend, logo or tag set.

| | |
| --- | --- |
| Network | GenLayer Studio Network, chain id `61999` |
| Contract | `0x1186B25395989334489759d8CA51e31088F2D55a` |
| Deploy tx | `0xa56fa899ae9f35d77f5eaaa8fc5946c765dc1600aa0cd61f3b30e3282391311f` |
| Explorer | <https://explorer-studio.genlayer.com/address/0x1186B25395989334489759d8CA51e31088F2D55a> |
| Source | [`contracts/dependency_gate.py`](contracts/dependency_gate.py) |
| Direct tests | **40 passed** (33 behaviour, 7 AST) |
| Source parity | **equal** on both reads: CLI 24,390 chars sha256 `3492551a…896cf6`; explorer raw source 24,391 chars sha256 `57f154e7…9b0caf` |

## What it does

A repository owner publishes a policy:

- a project name and the project's own SPDX license,
- an allowlist and a denylist (JSON arrays of single SPDX-ish tokens, no
  overlap; either may be empty).

They start a scan with a scan id and a JSON list of `{name, version?}` objects
(one to ten unique npm package names, optional exact semver). `run_scan` runs
one consensus round over the live npm registry. The result is one of three scan
states:

```
clean         every finding is clean
needs_review  at least one license was UNKNOWN, UNLICENSED or SEE LICENSE
blocked       at least one license is denied, or missed a non-empty allowlist
              without a live waiver (blocked wins over needs_review)
```

A clean scan makes `is_clear(project_id)` true for 90 days. A later non-clean
scan ends that clearance, and an inactive project is never clear. A waiver is a
per-package, expiring policy exception with a stored reason; it never deletes or
rewrites the finding.

## Why this is not release verification

The consensus input is registry **license metadata** plus a policy the owner
wrote on chain. There is no tag, release page, GitHub API, substring proof or
LLM judgement in the path. Every validator fetches the same deterministic JSON
endpoint, extracts one SPDX field, normalises it and must agree on the complete
canonical mapping. The compliance decision is then made in ordinary contract
code from that agreed mapping.

## The mechanism

### 1. Register

`register_project(name, license, allowed_json, denied_json)` stores the caller
as the lowercase owner address string, normalises each list entry to an
uppercase token, deduplicates, refuses allow/deny overlap and caps each list at
32 entries. The allowlist may be empty; an empty allowlist means "no allowlist
configured", not "deny everything".

### 2. Start a scan

`start_scan(project_id, scan_id, packages_json)` validates:

- 1..10 entries, unique after lowercasing;
- a conservative npm name: lowercase unscoped name or `@scope/name`, letters,
  digits, dot, underscore and hyphen, total at most 214 characters; URLs,
  spaces, paths, `node_modules` and `favicon.ico` are refused;
- optional version is exact semver (`1.2.3`, `2.0.0-rc.1`, `1.0.0+build.5`);
  absent or empty means `latest`.

The scan is stored as `pending` with its normalised package list.

### 3. One consensus round

`run_scan(scan_id)` calls `gl.eq_principle.strict_eq` **once**. Inside the
callback, every validator:

1. fetches `https://registry.npmjs.org/<name>/latest` or
   `https://registry.npmjs.org/<name>/<exact-version>` (scoped names are encoded
   as `@scope%2Fname`);
2. parses the JSON itself;
3. reads `license` as a string, or `license.type` when the registry returned an
   object;
4. normalises it: trim, collapse whitespace, uppercase, map
   `SEE LICENSE IN ...` to `SEE LICENSE`, map `NONE`/`NOASSERTION` to `UNKNOWN`,
   and require a single token matching `^[A-Z0-9][A-Z0-9.+-]*$`;
5. returns `json.dumps({package: token}, sort_keys=True, separators=(",", ":"))`.

`strict_eq` compares those canonical strings exactly. A validator that read a
different registry answer cannot settle the round. No LLM is called.

Failure is deterministic and fail-closed. The callback returns
`ERR <CODE> <package>`; after consensus the contract raises and writes nothing:

| Code | Cause |
| --- | --- |
| `FETCH_ERROR` | timeout, transport failure, empty body, non-text body |
| `NON_JSON` | HTML error page, unparseable JSON, non-object JSON, oversized body |
| `MISSING_LICENSE` | no `license`, `license: null`, object without `type` |
| `UNSUPPORTED_LICENSE` | an expression such as `(MIT OR Apache-2.0)`, or a token over 64 chars |

The scan stays `pending`, so the owner can retry after the registry recovers.
Nothing is partially stored.

### 4. Apply the policy in contract code

The agreed mapping is checked against the project's stored policy. Findings are
stored as JSON, one row per package:

```json
{
  "package": "rxjs",
  "version": "latest",
  "license": "APACHE-2.0",
  "status": "blocked",
  "reason": "license is not on the allowlist",
  "waived": false,
  "waiver_reason": "",
  "waiver_expires_at": ""
}
```

`version` is the requested spec (`latest` or the exact version), so the finding
says which registry endpoint produced the license.

### 5. Waive and clear

`waive(project_id, package, reason, expires_at)` is owner-only. It stores a
reason, an expiry and a creation time under `"<project_id>#<package>"`. A live
waiver affects only an allowlist miss for that exact package. The finding still
contains the license and reason; `waived`, `waiver_reason` and
`waiver_expires_at` make the exception visible. A denylisted license remains
blocked even with a waiver.

## State machine

```
Project:   active <---- set_active(true/false) ----> inactive
              |
              | one clean scan: last_clean_at = now
              v
           clear for 90 days ---- later blocked/needs_review scan ----> not clear
              |
              +---- 90 days elapsed ----> not clear
              +---- set_active(false) ---> not clear

Scan:      pending -- run_scan: all clean ----------------> clean
                     -- run_scan: any needs_review, no blocked -> needs_review
                     -- run_scan: any blocked ------------> blocked
                     -- fetch/JSON/license error --------> pending (no write)

Waiver:    stored until expires_at; evaluated at scan time against now.
           Expiry does not delete the row; it stops applying to later scans.
```

`is_clear` is derived, never stored as a boolean: active project, a non-zero
`last_clean_at`, and `now < last_clean_at + 90 days`. The boundary is exclusive:
at exactly 90 days the project is not clear.

## Access rules

| Method | Who |
| --- | --- |
| `register_project` | any address; the caller becomes the owner |
| `set_active`, `start_scan`, `run_scan`, `waive` | the project owner only |
| `get_project`, `get_scan`, `findings_of`, `is_clear`, `stats` | anyone |

Owner checks compare lowercase address strings from `gl.message.sender_address`.
There are no payments and no `Address` fields in storage.

## Policy rules

Precedence, highest first:

1. **denylisted** -> `blocked`; a waiver cannot override this.
2. **UNKNOWN / UNLICENSED / SEE LICENSE** -> `needs_review`; a waiver does not
   turn an unknown license into a clean one.
3. **non-empty allowlist, token not allowed, no live waiver** -> `blocked`.
4. **non-empty allowlist, token not allowed, live waiver** -> `clean` with the
   waiver recorded in the finding.
5. **allowed, or empty allowlist** -> `clean`.

Scan status is `blocked` if any finding is blocked, else `needs_review` if any
finding needs review, else `clean`. A clean scan sets `last_clean_at`; every
other completed scan resets it to zero.

## Storage and API

Storage is `TreeMap[str, ...]` plus `DynArray[str]` id lists. All stored
integers are `u256`; owners are stored as strings. The three dataclasses are
`Project`, `Scan` and `Waiver`.

| Method | Kind | Returns |
| --- | --- | --- |
| `register_project(name, license, allowed_json, denied_json)` | write | project |
| `set_active(project_id, active)` | write | project |
| `start_scan(project_id, scan_id, packages_json)` | write | scan (pending) |
| `run_scan(scan_id)` | write | scan with findings |
| `waive(project_id, package, reason, expires_at)` | write | waiver |
| `get_project(project_id)` | view | project, policy, clearance |
| `get_scan(scan_id)` | view | scan, packages, findings |
| `findings_of(scan_id)` | view | findings list |
| `is_clear(project_id)` | view | bool |
| `stats()` | view | counts |

## Deployed evidence

All links were fetched and returned HTTP 200 on 2026-12-04.

| Item | Value | Explorer |
| --- | --- | --- |
| Contract | `0x1186B25395989334489759d8CA51e31088F2D55a` | <https://explorer-studio.genlayer.com/address/0x1186B25395989334489759d8CA51e31088F2D55a> |
| Deploy tx | `0xa56fa899ae9f35d77f5eaaa8fc5946c765dc1600aa0cd61f3b30e3282391311f` | <https://explorer-studio.genlayer.com/tx/0xa56fa899ae9f35d77f5eaaa8fc5946c765dc1600aa0cd61f3b30e3282391311f> |
| Register project | `0x6b7970fccf4fa228d432712dc4bd3a7d697151aeeb8a9b5df613b2e4b6bc0339` | <https://explorer-studio.genlayer.com/tx/0x6b7970fccf4fa228d432712dc4bd3a7d697151aeeb8a9b5df613b2e4b6bc0339> |
| Start clean scan | `0x2b3948f2883ae7154f13c20314d3e36408050ca5fa43a9121cadf3afd36429e8` | <https://explorer-studio.genlayer.com/tx/0x2b3948f2883ae7154f13c20314d3e36408050ca5fa43a9121cadf3afd36429e8> |
| Run clean scan | `0xdf2ce8f20d214e9ed1efc1f7b4020526ea6c4b49bc746bcd50e3301acec1b6a8` | <https://explorer-studio.genlayer.com/tx/0xdf2ce8f20d214e9ed1efc1f7b4020526ea6c4b49bc746bcd50e3301acec1b6a8> |
| Start blocked scan | `0xb4e774c4f7d38128c6ad31899c81d7a06d998b3fe5a00d6619b06065a312f20a` | <https://explorer-studio.genlayer.com/tx/0xb4e774c4f7d38128c6ad31899c81d7a06d998b3fe5a00d6619b06065a312f20a> |
| Run blocked scan | `0xc080a38725b267f9dc3688b1d62d4bdaaa576ebd79f7632bd4caebe862b11b43` | <https://explorer-studio.genlayer.com/tx/0xc080a38725b267f9dc3688b1d62d4bdaaa576ebd79f7632bd4caebe862b11b43> |

### Live end-to-end run

The script verified the live registry values before spending a round:

```
lodash@4.18.1 license="MIT"
rxjs@7.8.2    license="Apache-2.0"
```

Project `#1`, owner `0x8452e511e5b3feeeeb99e278b4f9a3f0e340fa7e`, allow
`["MIT"]`, deny `[]`.

| Step | Result | Transaction |
| --- | --- | --- |
| `register_project` | owner and policy stored; `is_clear=false` | `0x6b7970fccf4fa228d432712dc4bd3a7d697151aeeb8a9b5df613b2e4b6bc0339` |
| `start_scan` lodash | pending, no findings yet | `0x2b3948f2883ae7154f13c20314d3e36408050ca5fa43a9121cadf3afd36429e8` |
| `run_scan` lodash | `clean`; finding `lodash` `MIT` `clean`; `is_clear=true` | `0xdf2ce8f20d214e9ed1efc1f7b4020526ea6c4b49bc746bcd50e3301acec1b6a8` |
| `start_scan` rxjs | pending, no findings yet | `0xb4e774c4f7d38128c6ad31899c81d7a06d998b3fe5a00d6619b06065a312f20a` |
| `run_scan` rxjs | `blocked`; finding `rxjs` `APACHE-2.0` `blocked`; `is_clear=false` | `0xc080a38725b267f9dc3688b1d62d4bdaaa576ebd79f7632bd4caebe862b11b43` |

Final `stats()`: `projects=1 scans=2 clean=1 blocked=1 needs_review=0 pending=0
waivers=0 clear_projects=0`.

The blocked finding, read back after the write:

```json
{"package":"rxjs","version":"latest","license":"APACHE-2.0",
 "status":"blocked","reason":"license is not on the allowlist",
 "waived":false,"waiver_reason":"","waiver_expires_at":""}
```

Raw evidence: [`evidence/deploy.json`](evidence/deploy.json),
[`evidence/e2e.json`](evidence/e2e.json). Every write waited for a `FINALIZED`
receipt and the leader `execution_result` was `SUCCESS`; the state readback
above is what the contract actually stored.

## Direct tests

40 tests: 33 behaviour tests and 7 AST lint tests. No network is used; the npm
registry is mocked through the SDK's nondeterministic harness, while the real
contract code, JSON parsing, normalisation, policy and storage run.

```bash
python3.13 -m venv .venv
.venv/bin/pip install "genlayer-test==0.29.2" pytest
env -u PYTHONPATH -u VIRTUAL_ENV -u PYTHONHOME \
  .venv/bin/python -m pytest tests/direct -q
```

Result:

```
40 passed
```

Covered:

- duplicate package, >10 packages, bad names, URLs, uppercase names, reserved
  names, bad versions, duplicate scan ids;
- exact-version endpoint selection, scoped-name URL encoding, license string
  vs license object;
- `MISSING_LICENSE`, `NON_JSON`, `FETCH_ERROR`, `UNSUPPORTED_LICENSE`, each
  leaving the scan `pending` and findings empty;
- allowlist pass/miss, denylist precedence, empty allowlist, unknown policy;
- waiver before expiry, waiver after expiry, waiver scoped to one package,
  waiver that cannot hide a denied license, future-expiry guard;
- 90-day clearance boundary (89d 23:59:59 clear, exactly 90d not clear), later
  blocked scan ending clearance, inactive project never clear;
- owner-only writes, stranger refusals, stats counts, unknown ids;
- AST checks: exact dependency header, dataclass fields, no `Address`, no plain
  `int` in storage, every stored integer `u256`, every contract method takes
  `self` first and has a return annotation, no `@staticmethod`, exact
  `TreeMap[str, ...]` / `DynArray[str]` containers, exact public method
  signatures.

## Source parity

The deployed source was read back from Studio and compared byte for byte with
the committed file after stripping the CLI's transport wrapper (leading blank
lines and the single `Result:` marker):

```bash
genlayer code 0x1186B25395989334489759d8CA51e31088F2D55a \
  --rpc https://studio.genlayer.com/api
node scripts/source_parity.js 0x1186B25395989334489759d8CA51e31088F2D55a
```

```
equal: true
cli.equal: true
cli.localSha256:  3492551a7d5bdf44d0431922a8ba6f7e97fc9e215fb4556734ca8032cb896cf6
cli.remoteSha256: 3492551a7d5bdf44d0431922a8ba6f7e97fc9e215fb4556734ca8032cb896cf6
cli.localChars: 24390
cli.remoteChars: 24390

explorer.equal: true
explorer.sha256: 57f154e7d23cbc5e6c7f1b527a6221d84ce5ad203bb1ee53614f59cc509b0caf
explorer.chars: 24391
```

The raw committed file, including its trailing newline, is exactly the
base64-decoded `data.contract_code` from the deploy transaction: 24,391 chars,
sha256 `57f154e7d23cbc5e6c7f1b527a6221d84ce5ad203bb1ee53614f59cc509b0caf`.
The CLI comparison strips trailing newlines on both sides; the remaining 24,390
source characters are identical. The deploy script recorded the same raw file
hash.

Raw evidence: [`evidence/source-parity.json`](evidence/source-parity.json).

## Deploy and reproduce

Dependencies are pinned: `genlayer-js` **2.2.0**. Every deploy and every write
uses `estimateTransactionFees` and passes `{distribution, feeValue}`. The
checked-in [`fee-profile.json`](fee-profile.json) pins the deploy row and a row
for each write method, all with:

```
leaderTimeunitsAllocation: 600
validatorTimeunitsAllocation: 600
executionBudgetPerRound: 20000000000000000
totalMessageFees: 0
appealRounds: 0
rotations: [0]
```

No deploy or write is attempted without fees.

```bash
npm ci
node scripts/deploy_studionet.js          # creates gitignored keys, prints address
node scripts/e2e_studionet.js <address>   # live npm rounds, sequential writes
node scripts/source_parity.js <address>   # byte comparison against deployed code
```

The deploy scripts create `scripts/.dependencygate-keys.json` with mode `0600`.
It is gitignored and no private key is committed. The public evidence contains
only addresses, public transactions and contract reads.

## Evidence table

| Evidence | File / link |
| --- | --- |
| Contract source | [contracts/dependency_gate.py](contracts/dependency_gate.py) |
| Fee profile | [fee-profile.json](fee-profile.json) |
| Direct tests | [tests/direct](https://github.com/Baophan00/dependencygate-genlayer/tree/main/tests/direct) |
| Direct test log (40 passed) | [evidence/tests.log](evidence/tests.log) |
| AST lint tests | [tests/direct/test_method_signature.py](tests/direct/test_method_signature.py) |
| Deploy receipt + readback | [evidence/deploy.json](evidence/deploy.json) |
| Deploy log | [evidence/deploy.log](evidence/deploy.log) |
| Live e2e (5 writes, 2 consensus rounds) | [evidence/e2e.json](evidence/e2e.json) |
| Live e2e log (every hash and readback) | [evidence/e2e.log](evidence/e2e.log) |
| Independent explorer audit (6/6 FINALIZED) | [evidence/explorer-audit.json](evidence/explorer-audit.json) |
| Source parity | [evidence/source-parity.json](evidence/source-parity.json) |
| Deploy explorer | <https://explorer-studio.genlayer.com/tx/0xa56fa899ae9f35d77f5eaaa8fc5946c765dc1600aa0cd61f3b30e3282391311f> |
| Contract explorer | <https://explorer-studio.genlayer.com/address/0x1186B25395989334489759d8CA51e31088F2D55a> |
| Clean scan tx | <https://explorer-studio.genlayer.com/tx/0xdf2ce8f20d214e9ed1efc1f7b4020526ea6c4b49bc746bcd50e3301acec1b6a8> |
| Blocked scan tx | <https://explorer-studio.genlayer.com/tx/0xc080a38725b267f9dc3688b1d62d4bdaaa576ebd79f7632bd4caebe862b11b43> |

## Residual risks

- **Latest is a moving target.** A scan of `latest` records the requested spec,
  not a resolved lockfile, and the registry can publish a new version later.
  Use exact versions when the answer must be reproducible.
- **Registry metadata is taken at face value.** The contract detects missing,
  unknown and unparseable license fields, not a package whose declared license
  is wrong. Legal review still matters.
- **Single-token policy.** SPDX expressions such as `MIT OR Apache-2.0` fail
  closed as `UNSUPPORTED_LICENSE` rather than being guessed at.
- **Direct dependencies only.** Transitive dependencies, bundled licenses and
  vendored code are outside the scan.
- **Waivers are policy exceptions, not legal advice.** They are visible on
  chain with a reason and an expiry, and cannot override a denylist.
- **Clearance is freshness, not a guarantee.** 90 days is a policy window; a
  later scan that is not clean resets it immediately.
- **Public Studio RPC.** The shared endpoint is rate limited; the scripts run
  writes sequentially, wait for `FINALIZED` and back off on transport errors.
  A deploy or write can still be delayed by the public queue.
- **Immutable contract.** There is no upgrade path; a policy change is a new
  project, not a mutation of an existing project's rules.

## License

MIT. See [LICENSE](LICENSE).
