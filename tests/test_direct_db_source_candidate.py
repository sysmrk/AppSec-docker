import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("candidate",Path(__file__).resolve().parents[1]/"scripts/source-candidate.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CandidateTests(unittest.TestCase):
    def fixture(self):
        c={"source":"example","source_version":"1.0-1","required_binaries":[{"package":"example","architecture":"amd64"}]}
        before={("example","amd64"):("1.0-1","example","1.0-1","install"),
                ("other","all"):("2.0","other","2.0","install")}
        after={**before,("example","amd64"):("1.0-1+appsec1","example","1.0-1+appsec1","install")}
        return c,before,after

    def test_exact_inventory(self):
        c,b,a=self.fixture()
        self.assertEqual(m.compare_inventory(b,a,c)["upgraded_count"],1)
        for bad in ({k:v for k,v in a.items() if k[0]!="other"},
                    {**a,("other","all"):("2.1","other","2.1","install")},
                    {**a,("extra","all"):("1.0","extra","1.0","install")}):
            with self.assertRaises(ValueError):
                m.compare_inventory(b,bad,c)

    def test_runtime_config_and_lineage(self):
        base={"Id":"old","Os":"linux","Architecture":"amd64","RootFS":{"Layers":["a"]},
              "Config":{"User":"1000","Cmd":["app"],"Env":["TEST=yes"]}}
        new={**base,"Id":"new","RootFS":{"Layers":["a","b"]}}
        m.lineage(base,new)
        with self.assertRaises(ValueError):
            m.lineage(base,{**new,"Config":{**new["Config"],"User":"root"}})
        with self.assertRaises(ValueError):
            m.lineage(base,{**new,"RootFS":{"Layers":["x","b"]}})

    def test_mixed_candidate_inventory(self):
        c,b,a=self.fixture()
        c["schema"]="appsec.source-build-target/v2"
        c["required_binaries"][0]["binary_version"]="1:1.0-1"
        key=("example","amd64")
        b[key]=("1:1.0-1","example","1.0-1","install")
        a[key]=("1:1.0-1+zzappsec1","example","1.0-1+zzappsec1","install")
        self.assertEqual(m.compare_inventory(b,a,c,{key:a[key][0]})["upgrades"][0]["after"],a[key][0])
        with self.assertRaises(ValueError):
            m.compare_inventory(b,a,c,{key:"1.0-1+zzappsec1"})
