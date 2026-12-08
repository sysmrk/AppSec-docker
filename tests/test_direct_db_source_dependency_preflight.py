import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("deps",Path(__file__).resolve().parents[1]/"scripts/source-dependency-preflight.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class DependencyPreflightTests(unittest.TestCase):
    def fixture(self):
        c={"source":"example","source_version":"1.0-1","required_binaries":[{"package":"example","architecture":"amd64"},{"package":"example-common","architecture":"all"}]}
        raw="example\t1.0-1\tamd64\texample\t1.0-1\tinstalled\tinstall\nexample-common\t1.0-1\tall\texample\t1.0-1\tinstalled\tinstall\n"
        return c,raw

    def test_exact_upgrade(self):
        c,raw=self.fixture()
        installed=m.exact_installed(raw,c)
        sim=("2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
             "Inst example [1.0-1] (1.0-1+appsec1 local [amd64])\n"
             "Inst example-common [1.0-1] (1.0-1+appsec1 local [all])\n"
             "Conf example (1.0-1+appsec1 local [amd64])\n"
             "Conf example-common (1.0-1+appsec1 local [all])\n")
        self.assertEqual(len(m.transaction(sim,installed,"1.0-1+appsec1")),2)
        for bad in (sim+"Remv other [1.0]\n",sim.replace("0 newly installed","1 newly installed"),
                    sim.replace("Conf example-common","Conf unrelated"),
                    sim.replace("1.0-1+appsec1","1.0-2")):
            with self.assertRaises(ValueError):
                m.transaction(bad,installed,"1.0-1+appsec1")

    def test_inventory_changes_and_hold(self):
        c,raw=self.fixture()
        for bad in (raw.splitlines()[0],raw.replace("\tinstalled\tinstall","\tinstalled\thold"),
                    raw.replace("example-common\t1.0-1","example-common\t1.0-2")):
            with self.assertRaises(ValueError):
                m.exact_installed(bad,c)

    def test_mixed_transaction(self):
        c,raw=self.fixture()
        c["schema"]="appsec.source-build-target/v2"
        c["required_binaries"][0]["binary_version"]="1:1.0-1"
        c["required_binaries"][1]["binary_version"]="1.0-1"
        raw=raw.replace("example\t1.0-1\tamd64","example\t1:1.0-1\tamd64",1)
        installed=m.exact_installed(raw,c)
        versions={("example","amd64"):"1:1.0-1+zzappsec1",("example-common","all"):"1.0-1+zzappsec1"}
        sim=("2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
             "Inst example [1:1.0-1] (1:1.0-1+zzappsec1 local [amd64])\n"
             "Inst example-common [1.0-1] (1.0-1+zzappsec1 local [all])\n"
             "Conf example (1:1.0-1+zzappsec1 local [amd64])\n"
             "Conf example-common (1.0-1+zzappsec1 local [all])\n")
        self.assertEqual(len(m.transaction(sim,installed,versions)),2)
        with self.assertRaises(ValueError):
            m.transaction(sim.replace("1:1.0-1+zzappsec1","1.0-1+zzappsec1"),installed,versions)
