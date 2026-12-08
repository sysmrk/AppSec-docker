import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("target",Path(__file__).resolve().parents[1]/"scripts/source-build-target.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceBuildTargetTests(unittest.TestCase):
    def fixture(self):
        return {"schema":"appsec.source-build-target/v1","target_image_id":"sha256:"+"a"*64,
                "distribution":"debian","release":"13","architecture":"amd64",
                "source":"example","source_version":"1.0-1",
                "required_binaries":[{"package":"example","architecture":"amd64"},
                                     {"package":"example-common","architecture":"all"}]}

    def test_release_and_architecture(self):
        d=m.validate(self.fixture(),"example","1.0-1")
        m.match_builder(d,("debian","13"),"amd64")
        for identity,arch in [(("ubuntu","24.04"),"amd64"),(("debian","12"),"amd64"),(("debian","13"),"arm64")]:
            with self.assertRaises(ValueError):
                m.match_builder(d,identity,arch)

    def test_missing_binary_and_extra(self):
        d=self.fixture()
        r=m.coverage(d,[{"package":"example","architecture":"amd64"},{"package":"example-dev","architecture":"amd64"}])
        self.assertEqual(r["status"],"required_outputs_missing")
        self.assertEqual(r["missing"],[{"package":"example-common","architecture":"all"}])
        self.assertFalse(r["additional_installation_authorized"])
        self.assertEqual(m.coverage(d,d["required_binaries"])["status"],"complete")

    def test_unsupported_and_identity_mismatch(self):
        d=self.fixture()
        with self.assertRaises(ValueError):
            m.validate(d,"other","1.0-1")
        d["distribution"]="alpine"
        with self.assertRaises(ValueError):
            m.validate(d,"example","1.0-1")

    def test_mixed_version_strict_upgrade(self):
        c=self.fixture()
        c["schema"]="appsec.source-build-target/v2"
        c["required_binaries"][0]["binary_version"]="1.0-1+b1"
        c["required_binaries"][1]["binary_version"]="1:1.0-1"
        m.validate(c,"example","1.0-1")
        local=m.local_source_version(c)
        row={"package":"example","architecture":"amd64","version":local,"source_version":local}
        m.check_output_version(c,row)
        with self.assertRaises(ValueError):
            m.check_output_version(c,{**row,"version":"1.0-1+appsec1"})
        epoch={"package":"example-common","architecture":"all","version":"1:"+local,"source_version":local}
        m.check_output_version(c,epoch)
        with self.assertRaises(ValueError):
            m.check_output_version(c,{**epoch,"version":local})
        with self.assertRaises(ValueError):
            m.check_output_version(c,{**epoch,"source_version":"1.0-1"})
