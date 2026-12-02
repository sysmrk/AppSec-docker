import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from appsecctl import direct_db_runtime as runtime

DB = "a" * 64
META = "b" * 64
SCANNER = "sha256:" + "c" * 64


def evidence(db=DB):
    return {"status": "observed", "db_sha256": db,
            "metadata_sha256": META, "scanner_image_id": SCANNER}


def record(snapshot):
    return {"raw_report": {"_appsec": {"direct_db_snapshot": snapshot}}}


class RuntimeTests(unittest.TestCase):
    def test_hash_observes_actual_mount(self):
        def shell(scanner, cache, command):
            self.assertEqual(scanner, SCANNER)
            self.assertEqual(cache, "/approved/cache")
            self.assertEqual(command, "sha256sum /cache/db/trivy.db /cache/db/metadata.json")
            return DB + "  /cache/db/trivy.db\n" + META + "  /cache/db/metadata.json\n"
        self.assertEqual(runtime.capture_scan_cache(SCANNER, "/approved/cache", shell),
                         {"db_sha256": DB, "metadata_sha256": META})

    def test_hash_rejects_malformed_or_wrong_path(self):
        with self.assertRaises(ValueError):
            runtime.capture_scan_cache(SCANNER, "/cache", lambda *args: DB + " /wrong\n" + META + " /cache/db/metadata.json")

    def test_db_changed_or_missing_means_unavailable(self):
        with patch.object(runtime, "capture", side_effect=AssertionError("Must not query")):
            self.assertEqual(runtime.compare(record(evidence()), record(evidence("d"*64)))["status"], "unavailable")
            self.assertEqual(runtime.compare(record(evidence()), record({}))["status"], "unavailable")

    def test_scan_hash_or_scanner_changed(self):
        before = {"db_sha256": DB, "metadata_sha256": META}
        self.assertEqual(runtime.scan_evidence(before, before, SCANNER, SCANNER), evidence())
        with self.assertRaises(ValueError):
            runtime.scan_evidence(before, {**before, "db_sha256": "d"*64}, SCANNER, SCANNER)
        with self.assertRaises(ValueError):
            runtime.scan_evidence(before, before, SCANNER, "sha256:"+"d"*64)

    def test_no_copa_fallback(self):
        with patch.dict(os.environ, {"APPSEC_V5_NATIVE_TEST": "true", "APPSEC_V4_FLEET_TEST": "false"}):
            with self.assertRaises(RuntimeError):
                runtime.require_native()
        with patch.dict(os.environ, {"APPSEC_V5_NATIVE_TEST": "true", "APPSEC_V4_FLEET_TEST": "true"}):
            runtime.require_native()

    def test_file_hash_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            f = root / "db"
            f.write_bytes(b"abc")
            self.assertEqual(runtime.file_hash(f), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            (root / "link").symlink_to(f)
            with self.assertRaises(ValueError):
                runtime.file_hash(root / "link")


if __name__ == "__main__":
    unittest.main()
