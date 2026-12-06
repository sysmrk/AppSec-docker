import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("source_bundle",Path(__file__).resolve().parents[1]/"scripts/verify-source-bundle.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class SourceBundleTests(unittest.TestCase):
    def fixture(self, root):
        items={"util-linux_2.41.5.orig.tar.xz":b"orig","util-linux_2.41.5-1.debian.tar.xz":b"debian"}
        lines=["Format: 3.0 (quilt)","Source: util-linux","Version: 2.41.5-1","Checksums-Sha256:"]
        for name,raw in items.items():
            (root/name).write_bytes(raw)
            lines.append(" "+hashlib.sha256(raw).hexdigest()+" "+str(len(raw))+" "+name)
        dsc=root/"source.dsc"
        dsc.write_bytes(b"signed fixture")
        return dsc,"\n".join(lines)

    def test_verified_bundle_does_not_grant_fix_credit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            dsc,control=self.fixture(root)
            with patch.object(mod,"verify_signature",return_value=control):
                result=mod.verify(dsc,root/"keyring","A"*40,"util-linux","2.41.5-1")
            self.assertEqual(result["status"],"signed_bundle_verified")
            self.assertEqual(len(result["archives"]),2)
            self.assertIsNone(result["verified_fix_count"])
            self.assertFalse(result["archive_suite_membership_verified"])

    def test_tamper_and_wrong_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            dsc,control=self.fixture(root)
            with patch.object(mod,"verify_signature",return_value=control):
                with self.assertRaises(ValueError):
                    mod.verify(dsc,root/"keyring","A"*40,"util-linux","2.42.4-1")
                (root/"util-linux_2.41.5.orig.tar.xz").write_bytes(b"evil")
                with self.assertRaisesRegex(ValueError,"SHA256 mismatch"):
                    mod.verify(dsc,root/"keyring","A"*40,"util-linux","2.41.5-1")

    def test_manifest_path_and_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            _,control=self.fixture(Path(tmp))
            with self.assertRaises(ValueError):
                mod.manifest(control.replace("util-linux_2.41.5.orig.tar.xz","../evil.tar.xz"),"util-linux","2.41.5-1")
            with self.assertRaises(ValueError):
                mod.manifest(control+"\n"+control.splitlines()[-1],"util-linux","2.41.5-1")
