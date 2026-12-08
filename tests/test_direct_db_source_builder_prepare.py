import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("builder",Path(__file__).resolve().parents[1]/"scripts/source-builder-prepare.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceBuilderTests(unittest.TestCase):
    def test_exact_dsc_not_moving_source(self):
        self.assertIn('build-dep "$1"',m.INSTALL)
        self.assertIn('test "$1" = /appsec-source.dsc',m.INSTALL)
        self.assertIn("--no-remove",m.INSTALL)
        self.assertNotIn("dpkg-buildpackage",m.INSTALL)
        self.assertIn("dpkg-checkbuilddeps /appsec-source.dsc",m.CHECK)
        self.assertIn("${binary:Package}",m.CHECK)

    def test_no_tag_delete_on_identity_change(self):
        tag="appsec-lab/source-builder:"+"a"*32
        image="sha256:"+"b"*64
        with patch.object(m.scan_evidence,"local_image_id",return_value="sha256:"+"c"*64),patch.object(m.subprocess,"run") as run:
            self.assertFalse(m.remove_tag(tag,image))
            run.assert_not_called()

    def test_no_foreign_mirror_fallback(self):
        with patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"iran"}):
            acquire=m.runpy.run_path(str(m.SCRIPTS/"source-acquire.py"))
            with self.assertRaises(ValueError):
                acquire["authorized"](["iut","debian"])

    def test_verified_cleartext_is_required(self):
        from types import SimpleNamespace
        import tempfile
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"signed.dsc"
            p.write_bytes(b"signed")
            contract={"source":"example","source_version":"1","architecture":"amd64",
                      "release":"13","target_image_id":"sha256:"+"a"*64}
            evidence={"dsc_sha256":hashlib.sha256(b"signed").hexdigest(),"archives":{"source.tar.gz":{}}}
            gate={"validate":lambda c,*args:c}
            acquire={"authorized":lambda names:{"iut":("a","b")}}
            verifier={"verify":lambda *args:evidence,"verify_signature":lambda *args:"Build-Depends: make\n",
                      "manifest":lambda *args:evidence["archives"]}
            def lookup(path):
                return {"source-build-target.py":gate,"source-acquire.py":acquire,
                        "verify-source-bundle.py":verifier}[Path(path).name]
            def provision(base,info,release,dsc,endpoints):
                self.assertEqual(dsc.read_bytes(),b"Build-Depends: make\n")
                return {"builder_image_id":"sha256:"+"b"*64}
            with patch.object(m.runpy,"run_path",side_effect=lookup),patch.object(m.apt,"inspect",return_value={}),patch.object(m,"provision_once",side_effect=provision):
                out=m.prepare("sha256:"+"c"*64,contract,p,p,"A"*40,["iut"])
            self.assertEqual(out["verified_dependency_control_sha256"],hashlib.sha256(b"Build-Depends: make\n").hexdigest())
