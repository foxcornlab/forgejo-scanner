import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import forgejo_scanner as fs

class Grade(unittest.TestCase):
    def test_17_0_4_actions_on_vulnerable(self):
        r = fs.grade("17.0.4", actions="enabled")
        self.assertEqual(r["overall"], "VULNERABLE")
        self.assertEqual(r["findings"]["CVE-2026-159194"], "VULNERABLE")
    def test_15_0_14_note_patch_again(self):
        r = fs.grade("15.0.14", actions="enabled")
        self.assertTrue(any("patch again" in n for n in r["notes"]))
    def test_16_no_fix_note(self):
        r = fs.grade("16.0.7", actions="enabled")
        self.assertEqual(r["overall"], "VULNERABLE")
        self.assertTrue(any("no fix" in n for n in r["notes"]))
    def test_old_line_vulnerable(self):
        self.assertEqual(fs.grade("14.0.1", actions="enabled")["overall"], "VULNERABLE")
    def test_actions_disabled_mitigated_never_patched(self):
        r = fs.grade("17.0.4", actions="disabled", indexer="database", trusted_ssh_ca="no")
        self.assertEqual(r["findings"]["CVE-2026-159194"], "MITIGATED")
        self.assertNotEqual(r["overall"], "PATCHED")
    def test_actions_unknown_possible(self):
        r = fs.grade("17.0.4")
        self.assertEqual(r["findings"]["CVE-2026-159194"], "POSSIBLE")
    def test_patched_clean(self):
        r = fs.grade("17.0.5", actions="enabled", indexer="database", secrets_review="done")
        self.assertEqual(r["overall"], "PATCHED")
    def test_patched_lts_clean(self):
        r = fs.grade("15.0.15", indexer="bleve", index_rebuilt="yes", secrets_review="done")
        self.assertEqual(r["overall"], "PATCHED")
    def test_patched_index_not_rebuilt(self):
        r = fs.grade("17.0.5", indexer="meilisearch", index_rebuilt="no", secrets_review="done")
        self.assertEqual(r["findings"]["CVE-2026-159196"], "ACTION_REQUIRED")
        self.assertEqual(r["overall"], "ACTION_REQUIRED")
    def test_patched_review_required(self):
        r = fs.grade("17.0.5", indexer="database")
        self.assertEqual(r["overall"], "PATCHED_REVIEW_REQUIRED")
    def test_future_major_unknown(self):
        self.assertEqual(fs.grade("18.0.0", secrets_review="done")["overall"], "UNKNOWN")
    def test_bad_version_unknown(self):
        self.assertEqual(fs.grade("banana")["overall"], "UNKNOWN")
    def test_ssh_ca_posture(self):
        self.assertEqual(fs.grade("17.0.4", actions="disabled", trusted_ssh_ca="no")["findings"]["CVE-2026-159197"], "NOT_EXPOSED")
        self.assertEqual(fs.grade("17.0.4", actions="disabled", trusted_ssh_ca="yes")["findings"]["CVE-2026-159197"], "VULNERABLE")
    def test_v_prefix(self):
        self.assertEqual(fs.parse_version("v17.0.5"), (17, 0, 5))

class Files(unittest.TestCase):
    def test_app_ini(self):
        with tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False) as fh:
            fh.write("[actions]\nENABLED = false\n[indexer]\nISSUE_INDEXER_TYPE = bleve\n[security]\nSECRET_KEY = should-not-leak\n")
            path = fh.name
        out = fs.read_app_ini(path)
        self.assertEqual(out, {"actions": "disabled", "indexer": "bleve"})
        self.assertNotIn("should-not-leak", json.dumps(out))
    def test_log_hunt(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("normal line\nrun pull_request_target base=main-3-gabc1234\n")
            path = fh.name
        hits = fs.hunt_logs(path)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["line"], 2)

class Probe(unittest.TestCase):
    def test_single_get_version(self):
        seen = []
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                body = json.dumps({"version": "17.0.4"}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            v = fs.probe(f"http://127.0.0.1:{srv.server_port}")
        finally:
            srv.shutdown()
        self.assertEqual(v, "17.0.4")
        self.assertEqual(seen, ["/api/forgejo/v1/version"])

class Cli(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(fs.main(["--version", "17.0.4", "--actions", "enabled"]), 1)
        self.assertEqual(fs.main(["--version", "17.0.5", "--indexer", "database", "--secrets-review", "done"]), 0)
        self.assertEqual(fs.main(["--version", "17.0.5"]), 2)
        self.assertEqual(fs.main(["--list"]), 0)
    def test_inventory(self):
        fleet = [{"name": "a", "version": "17.0.5", "indexer": "database", "secrets_review": "done"},
                 {"name": "b", "version": "16.0.7", "actions": "enabled"}]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(fleet, fh); path = fh.name
        self.assertEqual(fs.main(["--inventory-json", path, "--json"]), 1)

if __name__ == "__main__":
    unittest.main()
