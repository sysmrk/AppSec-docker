import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("source_compare", Path(__file__).resolve().parents[1] / "scripts/source-file-comparison.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class SourceComparisonTests(unittest.TestCase):
    def test_match_does_not_grant_fix(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            for root in (a,b):
                (Path(root)/"fix.c").write_text("same")
            result=mod.compare(a,b,["fix.c"])
            self.assertEqual(result["status"],"all_selected_files_identical")
            self.assertIsNone(result["verified_fix_count"])
            self.assertFalse(result["publication_authorized"])
            self.assertFalse(result["binary_provenance_verified"])

    def test_different_missing_and_symlink(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            (Path(a)/"fix.c").write_text("one")
            (Path(b)/"fix.c").write_text("two")
            (Path(b)/"link.c").symlink_to(Path(a)/"fix.c")
            (Path(a)/"link.c").write_text("one")
            result=mod.compare(a,b,["fix.c","missing.c","link.c"])
            self.assertEqual([r["status"] for r in result["files"]],
                ["different_review_required","unavailable","unavailable"])
            self.assertEqual(result["status"],"review_required")

    def test_invalid_and_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            self.assertEqual(mod.compare(a,b,["../secret"])["files"][0]["status"],"unavailable")
            with self.assertRaises(ValueError):
                mod.compare(a,b,["x","x"])
            with self.assertRaises(ValueError):
                mod.compare(a,b,[])
