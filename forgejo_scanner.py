#!/usr/bin/env python3
"""Detection-only triage for Forgejo CVE-2026-159194 and companions.

Never opens a pull request, runs a workflow, or sends a spoofed header.
Grading is operator-supplied version plus posture; the optional URL probe
is one plain GET of /api/forgejo/v1/version.
"""
import argparse, configparser, json, re, sys, urllib.request, urllib.error

CVES = {
    "CVE-2026-159194": {"cvss": "9.9", "title": "Non-branch PR base runs attacker pull_request_target workflow with repository secrets (CWE-843)"},
    "CVE-2026-159195": {"cvss": "6.3", "title": "Symlink-following writes inside temp dir during repository initialisation"},
    "CVE-2026-159196": {"cvss": "3.7", "title": "Anonymous issue search leaks public repos with private owners (bleve/Elasticsearch/Meilisearch)"},
    "CVE-2026-159197": {"cvss": "4.2", "title": "SSH public-key/principal confusion with a trusted CA"},
}
EXTERNAL_INDEXERS = {"bleve", "elasticsearch", "meilisearch"}

def parse_version(raw):
    if raw is None:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(raw).strip().lstrip("vV"))
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())

def version_state(v):
    """Return 'patched', 'vulnerable', or 'unknown' for the Dec 23 2026 batch."""
    if v is None:
        return "unknown"
    if (15, 0, 15) <= v < (16, 0, 0):
        return "patched"
    if (17, 0, 5) <= v < (18, 0, 0):
        return "patched"
    if v >= (18, 0, 0):
        return "unknown"  # future major: verify it carries the Dec 23 fixes
    return "vulnerable"  # <15.0.15 incl. 14.x and older; 16.x (no fix); 17.0.0-17.0.4

def grade(version, actions="unknown", indexer="unknown", index_rebuilt="unknown",
          trusted_ssh_ca="unknown", secrets_review="unknown"):
    v = parse_version(version)
    state = version_state(v)
    findings = {}
    notes = []
    if v and (16, 0, 0) <= v < (17, 0, 0):
        notes.append("16.x is discontinued with no fix for this batch: move to 17.0.5.")
    if v in ((15, 0, 14), (17, 0, 4)):
        notes.append("15.0.14 / 17.0.4 (17 Dec) do not fix CVE-2026-159194: patch again.")
    for cve in CVES:
        if state == "unknown":
            findings[cve] = "UNKNOWN"
        elif state == "patched":
            findings[cve] = "PATCHED"
        else:
            findings[cve] = "VULNERABLE"
    if state == "vulnerable":
        if actions == "disabled":
            findings["CVE-2026-159194"] = "MITIGATED"
            notes.append("Actions disabled mitigates CVE-2026-159194; it never grades patched. Upgrade before re-enabling.")
        elif actions == "unknown":
            findings["CVE-2026-159194"] = "POSSIBLE"
            notes.append("Actions is enabled by default; posture unknown, so CVE-2026-159194 grades POSSIBLE, not clean.")
        if indexer == "database":
            findings["CVE-2026-159196"] = "POSSIBLE"
            notes.append("An earlier fix covered only the database indexer; which build your line got it in is not pinned here, so CVE-2026-159196 stays POSSIBLE on a vulnerable version.")
        elif indexer == "unknown":
            findings["CVE-2026-159196"] = "POSSIBLE"
        if trusted_ssh_ca == "no":
            findings["CVE-2026-159197"] = "NOT_EXPOSED"
        elif trusted_ssh_ca == "unknown":
            findings["CVE-2026-159197"] = "POSSIBLE"
    if state == "patched":
        if indexer in EXTERNAL_INDEXERS and index_rebuilt != "yes":
            findings["CVE-2026-159196"] = "ACTION_REQUIRED"
            notes.append("Run 'Rebuild issue indexer' from the admin cron panel: without it the CVE-2026-159196 fix does not take effect on bleve/Elasticsearch/Meilisearch.")
        if secrets_review != "done":
            notes.append("Patched is not clean: review pull_request_target runs whose workflow came from a commit on no branch, and rotate Actions secrets plus anything they unlock where found.")
    statuses = set(findings.values())
    if "VULNERABLE" in statuses:
        overall = "VULNERABLE"
    elif state == "unknown":
        overall = "UNKNOWN"
    elif "ACTION_REQUIRED" in statuses:
        overall = "ACTION_REQUIRED"
    elif statuses & {"MITIGATED", "POSSIBLE"}:
        overall = "MITIGATED" if statuses <= {"MITIGATED", "PATCHED", "NOT_EXPOSED"} else "POSSIBLE"
    elif state == "patched" and secrets_review != "done":
        overall = "PATCHED_REVIEW_REQUIRED"
    else:
        overall = "PATCHED"
    return {"version": ".".join(map(str, v)) if v else version, "overall": overall,
            "findings": findings, "notes": notes}

def probe(url):
    """One plain GET of the version endpoint. Returns version string or None."""
    base = url.rstrip("/")
    req = urllib.request.Request(base + "/api/forgejo/v1/version",
                                 headers={"User-Agent": "forgejo-scanner (detection-only)"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        return data.get("version")
    except Exception:
        return None

def read_app_ini(path):
    """Read only [actions] ENABLED and [indexer] ISSUE_INDEXER_TYPE. No secrets."""
    cfg = configparser.ConfigParser(strict=False)
    cfg.optionxform = str.lower
    try:
        cfg.read(path)
    except Exception:
        return {}
    out = {}
    if cfg.has_option("actions", "enabled"):
        val = cfg.get("actions", "enabled").strip().lower()
        out["actions"] = "enabled" if val in ("true", "1", "yes") else "disabled" if val in ("false", "0", "no") else "unknown"
    if cfg.has_option("indexer", "issue_indexer_type"):
        val = cfg.get("indexer", "issue_indexer_type").strip().lower()
        out["indexer"] = val if val in EXTERNAL_INDEXERS | {"database"} else "unknown"
    return out

LOG_MARKERS = [
    (re.compile(r"pull_request_target"), "pull_request_target workflow run"),
    (re.compile(r"refs/pull/\d+/head"), "PR head ref"),
    (re.compile(r"\b[\w./-]+-\d+-g[0-9a-f]{7,40}\b"), "describe-style ref named as a base (e.g. main-1-g<hex>)"),
]

def hunt_logs(path):
    hits = []
    with open(path, errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            for pat, label in LOG_MARKERS:
                if pat.search(line):
                    hits.append({"line": i, "marker": label, "text": line.strip()[:200]})
                    break
    return hits

def main(argv=None):
    p = argparse.ArgumentParser(description="Detection-only Forgejo CVE-2026-159194 triage")
    p.add_argument("--version")
    p.add_argument("--url", help="presence/version probe only: one GET /api/forgejo/v1/version")
    p.add_argument("--app-ini", help="local app.ini; reads only actions/indexer posture keys")
    p.add_argument("--actions", choices=["enabled", "disabled", "unknown"], default="unknown")
    p.add_argument("--indexer", choices=["bleve", "elasticsearch", "meilisearch", "database", "unknown"], default="unknown")
    p.add_argument("--index-rebuilt", choices=["yes", "no", "unknown"], default="unknown")
    p.add_argument("--trusted-ssh-ca", choices=["yes", "no", "unknown"], default="unknown")
    p.add_argument("--secrets-review", choices=["done", "not-done", "unknown"], default="unknown")
    p.add_argument("--logs")
    p.add_argument("--inventory-json")
    p.add_argument("--list", action="store_true")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if a.list:
        for cve, meta in CVES.items():
            print(f"{cve}  CVSS {meta['cvss']}  {meta['title']}")
        print("Fixed: 15.0.15 (LTS) and 17.0.5, 23 Dec 2026. 16.x: no fix, move to 17.0.5.")
        return 0
    if a.inventory_json:
        with open(a.inventory_json) as fh:
            fleet = json.load(fh)
        results = []
        for host in fleet:
            r = grade(host.get("version"), host.get("actions", "unknown"), host.get("indexer", "unknown"),
                      host.get("index_rebuilt", "unknown"), host.get("trusted_ssh_ca", "unknown"),
                      host.get("secrets_review", "unknown"))
            r["name"] = host.get("name", "?")
            results.append(r)
        print(json.dumps(results, indent=2) if a.json else
              "\n".join(f"{r['name']}: {r['version']} -> {r['overall']}" for r in results))
        if any(r["overall"] == "VULNERABLE" for r in results):
            return 1
        return 0 if all(r["overall"] == "PATCHED" for r in results) else 2
    version = a.version
    if a.url and not version:
        version = probe(a.url)
        if not version:
            print("UNKNOWN: version endpoint did not answer; supply --version from the admin panel.")
            return 2
    if not version:
        p.error("--version, --url, --inventory-json, or --list is required")
    posture = {"actions": a.actions, "indexer": a.indexer}
    if a.app_ini:
        for k, val in read_app_ini(a.app_ini).items():
            if posture[k] == "unknown":
                posture[k] = val
    r = grade(version, posture["actions"], posture["indexer"], a.index_rebuilt,
              a.trusted_ssh_ca, a.secrets_review)
    if a.logs:
        r["log_hits"] = hunt_logs(a.logs)
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"Forgejo {r['version']}: {r['overall']}")
        for cve, status in r["findings"].items():
            print(f"  {cve} (CVSS {CVES[cve]['cvss']}): {status}")
        for note in r["notes"]:
            print(f"  note: {note}")
        for hit in r.get("log_hits", []):
            print(f"  log line {hit['line']}: {hit['marker']}")
    return {"PATCHED": 0, "VULNERABLE": 1}.get(r["overall"], 2)

if __name__ == "__main__":
    sys.exit(main())
