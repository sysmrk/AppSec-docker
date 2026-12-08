import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("discovery",Path(__file__).resolve().parents[1]/"scripts/source-patch-discovery.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class PatchDiscoveryTests(unittest.TestCase):
    def test_order_and_exact_cve_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            directory=root/"debian/patches"
            directory.mkdir(parents=True)
            names=["CVE-2024-123456.patch","CVE-2024-12345-part2.patch","CVE-2024-12345-part1.patch"]
            (directory/"series").write_text("\n".join(names)+"\n")
            for n in names:
                (directory/n).write_bytes(b"test patch")
            result=m.select(root,["CVE-2024-12345"])
            self.assertEqual([p["file"] for p in result["patches"]],names[1:])
            self.assertFalse(result["semantic_fix_verified"])
            output=root/"output"
            receipt=m.materialize({**result,"schema":"appsec.source-patch-discovery/v1"},output,["CVE-2024-12345"])
            self.assertTrue((output/"patches"/names[1]).is_file())
            self.assertTrue(receipt["reverification_required"])
            self.assertFalse(receipt["build_authorized"])
            missing=m.select(root,["CVE-2024-99999"])
            self.assertEqual(missing["status"],"review_required")

    def test_unsupported_path_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            d=root/"debian/patches"
            d.mkdir(parents=True)
            n="CVE-2024-12345.patch"
            (d/"series").write_text(n+" -p0\n")
            (d/n).write_bytes(b"patch")
            with self.assertRaises(ValueError):
                m.select(root,["CVE-2024-12345"])
            (d/"series").write_text(n+"\n")
            (d/n).unlink()
            (d/n).symlink_to("/etc/passwd")
            with self.assertRaises(ValueError):
                m.select(root,["CVE-2024-12345"])

    def test_modified_output_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            d=root/"debian/patches"
            d.mkdir(parents=True)
            n="CVE-2024-12345.patch"
            (d/"series").write_text(n+"\n")
            (d/n).write_bytes(b"patch")
            result=m.select(root,["CVE-2024-12345"])
            result["patches"][0]["sha256"]="a"*64
            with self.assertRaises(ValueError):
                m.materialize({**result,"schema":"appsec.source-patch-discovery/v1"},root/"out",["CVE-2024-12345"])
            self.assertFalse((root/"out").exists())
