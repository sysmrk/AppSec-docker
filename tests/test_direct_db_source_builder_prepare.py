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
