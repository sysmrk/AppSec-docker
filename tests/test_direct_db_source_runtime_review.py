import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("runtime",Path(__file__).resolve().parents[1]/"scripts/source-runtime-review.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class RuntimeProbeTests(unittest.TestCase):
    def fixture(self):
        exp={"exit_code":0,"stdout_sha256":"a"*64}
        return {"schema":"appsec.runtime-probes/v1","probes":[{"name":"read","argv":["/bin/cat","/example"],"timeout_seconds":10,
                "baseline":dict(exp),"candidate":dict(exp)}]}

    def test_explicit_and_bounded(self):
        d=self.fixture()
        self.assertEqual(len(m.validate(d)),1)
        for key,value in (("argv",["cat"]),("timeout_seconds",121),("candidate",{"exit_code":1,"stdout_sha256":"a"*64})):
            d=self.fixture();d["probes"][0][key]=value
            with self.assertRaises(ValueError):
                m.validate(d)

    def test_no_probes_no_success(self):
        d=self.fixture();d["probes"]=[]
        with self.assertRaises(ValueError):
            m.validate(d)

    def test_hash_and_exit_required(self):
        e=self.fixture()["probes"][0]["candidate"]
        self.assertTrue(m.matches(e,e))
        self.assertFalse(m.matches({**e,"stdout_sha256":"b"*64},e))
        self.assertFalse(m.matches({**e,"exit_code":1},e))
