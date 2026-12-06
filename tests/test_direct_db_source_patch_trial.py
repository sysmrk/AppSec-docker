import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("source_trial",Path(__file__).resolve().parents[1]/"scripts/source-patch-trial.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class SourcePatchTrialTests(unittest.TestCase):
    def test_patch_pin_and_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)
            p=d/"fix.patch"
            p.write_bytes(b"example")
            (d/"patches.json").write_text(json.dumps([{"file":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}]))
            self.assertEqual(mod.load_patches(d)[0][2],b"example")
            p.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError,"SHA256"):
                mod.load_patches(d)

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)
            (d/"patches.json").write_text(json.dumps([{"file":"../fix.patch","sha256":"a"*64}]))
            with self.assertRaises(ValueError):
                mod.load_patches(d)
