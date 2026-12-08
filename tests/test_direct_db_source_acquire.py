import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("acquire",Path(__file__).resolve().parents[1]/"scripts/source-acquire.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceAcquisitionTests(unittest.TestCase):
    def test_domestic_mirror_order_and_no_global_fallback(self):
        with patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"iran"}):
            self.assertEqual(list(m.authorized(["iut","arvan"])),["iut","arvan"])
            for invalid in (["iut","debian"],[],["iut","iut"]):
                with self.assertRaises(ValueError):
                    m.authorized(invalid)

    def test_fallback_only_after_exact_absence(self):
        exc=subprocess.CalledProcessError(100,["docker"],stderr="E: Can not find version '1' of package 'example'")
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/"input"
            with patch.object(m,"acquire_once",side_effect=[exc,None]) as run:
                result,attempts=m.ordered("image","13",{"a":("a","b"),"b":("c","d")},"source",["example=1"],dest,lambda p:"ok")
            self.assertEqual(result,"ok")
            self.assertEqual([r["status"] for r in attempts],["exact_version_unavailable","acquired"])
            self.assertEqual(run.call_count,2)

    def test_signature_failure_never_falls_back(self):
        exc=subprocess.CalledProcessError(100,["docker"],stderr="E: The repository is not signed")
        with tempfile.TemporaryDirectory() as tmp,patch.object(m,"acquire_once",side_effect=exc) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                m.ordered("image","13",{"a":("a","b"),"b":("c","d")},"source",["example=1"],Path(tmp)/"input",lambda p:None)
            self.assertEqual(run.call_count,1)

    def test_check_failure_never_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(m,"acquire_once") as run:
            with self.assertRaises(ValueError):
                m.ordered("image","13",{"a":("a","b"),"b":("c","d")},"source",["example=1"],Path(tmp)/"input",
                          lambda p: (_ for _ in ()).throw(ValueError("bad signature")))
            self.assertEqual(run.call_count,1)

    def test_no_install_or_source_extraction(self):
        self.assertIn("source --download-only --only-source",m.SCRIPT)
        self.assertIn("APT::Get::AllowUnauthenticated",m.SCRIPT)
        self.assertIn('Acquire::Check-Valid-Until "true"',m.SCRIPT)
        self.assertNotIn("apt-get install",m.SCRIPT)

    def test_newer_reference_sources_only(self):
        block=m.APT_SETUP.split('if test "$mode" = reference; then',1)[1].split("apt-get update",1)[0]
        self.assertIn('deb-src [signed-by=',block)
        self.assertNotIn("printf 'deb ",block)
        self.assertIn('> "$work/sources"',block)
        self.assertIn("trixie|forky",block)
        self.assertIn("source|reference) apt-get source --download-only",m.SCRIPT)
