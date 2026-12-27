# `forgejo-scanner`

Detection-only per-`CVE` triage for `CVE-2026-159194`, the `Forgejo Actions` flaw where a signed-in user names an unintended `Git` reference (describe-style, e.g. `main-1-g<hex>`) as a pull request base instead of a branch, so an attacker-supplied workflow runs under `pull_request_target` with the repository's `Actions` secrets (`CWE-843`, `CVSS 3.1 9.9`). The `CVE` record says it was exploited in the wild in `December 2026`: `Codeberg` reported on `22 Dec` that it was used against the `Forgejo` organisation there, with no other organisation or user affected, and `Actions` disabled site-wide until the fix. Fixed `23 Dec 2026` in `15.0.15` (`LTS`) and `17.0.5`. It is **not** in `CISA KEV` as of `27 Dec 2026` (catalog still `2026.12.23`); exploitation is confirmed by the `CVE` record and `Codeberg`, not by `KEV`, and this scanner says so. Nothing here opens a pull request, runs a workflow, or sends a spoofed header: grading is operator-supplied version plus posture, `--app-ini` reads only the `actions`/`indexer` posture keys from a local `app.ini`, and the optional `URL` probe is one plain `GET /api/forgejo/v1/version`.

## `What it checks`

| `CVE` | `Flaw` | `CVSS` | `Affected` |
| --- | --- | --- | --- |
| `CVE-2026-159194` | Non-branch `PR` base runs attacker `pull_request_target` workflow with repo secrets | `9.9` | Before `15.0.15`, and `16.0.0` through `17.0.4` |
| `CVE-2026-159195` | Symlink-following writes inside the temp directory during repository initialisation | `6.3` | Same ranges |
| `CVE-2026-159196` | Anonymous issue search leaks public repos with private owners (`bleve`/`Elasticsearch`/`Meilisearch`) | `3.7` | Same ranges |
| `CVE-2026-159197` | `SSH` public-key/principal confusion when a trusted `CA` is configured | `4.2` | Same ranges |

Fixed for all four: `15.0.15` (`LTS`, supported to `15 Jul 2027`) and `17.0.5` (supported to `28 Jan 2027`). Preconditions for the exploited path: `Actions` enabled (the default), a runner picks up the job, and secrets reachable from the repository.

## `Usage`

```bash
python3 forgejo_scanner.py --version 17.0.4 --actions enabled
python3 forgejo_scanner.py --version 15.0.15 --indexer bleve --index-rebuilt no
python3 forgejo_scanner.py --version 17.0.5 --indexer database --secrets-review done
python3 forgejo_scanner.py --app-ini /path/to/app.ini --version 16.0.7
python3 forgejo_scanner.py --url https://git.example.com  # one version GET only
python3 forgejo_scanner.py --version 17.0.4 --logs forgejo.log
python3 forgejo_scanner.py --inventory-json fleet.example.json --json
python3 forgejo_scanner.py --list
```

Exit codes: `0` patched, `1` vulnerable, `2` unknown/mitigated/possible/action-required/review-required (never read as clean), `3` usage error.

## `Traps`

* The `16.x` trap. `16.x` is discontinued and gets no fix: there is no `16.0.8`. A `16.x` server grades `VULNERABLE` here until it moves to `17.0.5`, however current it looks.
* The `patched last week` trap. `15.0.14` and `17.0.4` (`17 Dec`) were security releases and do **not** fix `CVE-2026-159194`; the `CVE-2026-159195` write path is exactly the inside-the-repository case that round missed. Patch again.
* The mitigation trap. `ENABLED = false` under `[actions]` in `app.ini` plus a full restart grades `MITIGATED`, never `PATCHED`. Posture drifts; the version is the fix. Re-enable `Actions` only on `15.0.15` / `17.0.5` or later on those lines.
* The indexer trap. On `bleve`, `Elasticsearch`, or `Meilisearch`, upgrading alone does not close `CVE-2026-159196`: run `Rebuild issue indexer` from the admin cron panel, or this scanner grades `ACTION_REQUIRED`. An earlier fix covered only the database indexer, so a vulnerable version on the database indexer grades `POSSIBLE` there, not clean.
* The patched-is-not-clean trap. Exploitation predates the fix: review `pull_request_target` runs whose workflow came from a commit on no branch, and rotate `Actions` secrets plus anything they unlock (deploy keys, registry and cloud tokens) where found. A patched grade without that review reads `PATCHED_REVIEW_REQUIRED`. `--logs` hunts `pull_request_target` runs, `refs/pull/<n>/head`, and describe-style base refs.
* The tracker trap. Some trackers render older `Forgejo` `CVE`s (`CVE-2026-119545`, `CVE-2026-119546`) as affecting through `15.0.15` / `17.0.5` while their own records cap them at earlier builds, and one matches a `Gitea` Docker-image flaw (`CVE-2026-20896`) against `Forgejo`. Those are carried as disagreements, not grades: `PATCHED` here means patched for this batch, not clean overall. The `CVE` record names only `Forgejo`; whether `Gitea` shares the flaw is not stated, so this scanner does not grade `Gitea`.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`19` tests: the `16.x` no-fix line, the `15.0.14`/`17.0.4` patch-again note, mitigation never reading as patched, unknown posture grading `POSSIBLE`, the indexer-rebuild requirement, patched-review-required, future-major `UNKNOWN`, `app.ini` posture parsing without leaking secret values, log hunt, a mock-server probe asserting exactly one plain `GET /api/forgejo/v1/version`, `CLI` exit codes, and inventory mode.

## `Sources`

* `Forgejo` security announcement `#66` and the `15.0.15` / `17.0.5` release notes (`23 Dec 2026`): fixed builds, the four fixes, the indexer rebuild, the `Actions` mitigation
* `Codeberg` statement (`22 Dec 2026`): exploitation against the `Forgejo` organisation, no other org or user affected, `Actions` disabled
* `CVE-2026-159194` record (published `24 Dec 2026`): `CVSS 3.1 9.9`, `CWE-843`, exploited in the wild in `December 2026`
* `Patronum`, `Ostorlab`, `danar.id`, `wz-it`, `FOSS Post` (`24-26 Dec 2026`): corroboration of ranges, support windows, and the disagreements above

Where sources disagree, this scanner says so: tracker range renderings for the older `CVE`s and the `Gitea` image flaw (carried, not graded), and `KEV` absence versus confirmed exploitation.

## `Related work`

No `nuclei` template for `CVE-2026-159194` was found on `27 Dec 2026`, and no prior `foxcornlab` `Forgejo` coverage existed. If a template lands upstream, this stays the standalone counterpart: per-`CVE` grading plus posture, without ever opening a pull request.

## `Thanks to`

* `Forgejo` and `Codeberg` — for the fast fix and the plain exploitation statement
* `Patronum` and `Ostorlab` — for the timeline and range tables

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `Forgejo` with `Actions` on, upgrade to `15.0.15` or `17.0.5` today, rebuild the issue index if you use an external indexer, then do the secret-rotation review: this one was used against the project itself.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
