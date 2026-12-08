import unittest
from unittest.mock import patch
from appsecctl import source_build_contracts as c

ID="sha256:"+"a"*64


class SourceBuildContractsTests(unittest.TestCase):
    def fixture(self):
        index={"example":{("1.0-1","example","1.0-1","amd64")},
               "example-common":{("1.0-1","example","1.0-1","all")},
               "other":{("2.0","other","2.0","amd64")}}
        rows=[{"after_identity":["1.0-1","example","1.0-1","amd64"],"after_occurrences":3}]
        return index,rows

    def test_nonvulnerable_sibling_required(self):
        i,r=self.fixture()
        out=c.derive(i,r,ID,"13","amd64")
        self.assertEqual(len(out["contracts"]),1)
        self.assertEqual(out["contracts"][0]["required_binaries"],
                         [{"package":"example","architecture":"amd64"},
                          {"package":"example-common","architecture":"all"}])
        self.assertFalse(out["publication_authorized"])

    def test_mixed_source_versions_blocked(self):
        i,r=self.fixture()
        i["example-common"]={("1.0-2","example","1.0-2","all")}
        out=c.derive(i,r,ID,"13","amd64")
        self.assertEqual(out["contracts"],[])
        self.assertEqual(out["status"],"partial")

    def test_unverified_inventory_and_unsupported_distribution(self):
        with patch.object(c.scan_evidence,"archive_platform",side_effect=AssertionError("must not inspect")):
            self.assertEqual(c.from_verified_report({"Metadata":{"OS":{"Family":"debian"}}},{},{"matches":False})["status"],"unavailable")
            self.assertEqual(c.from_verified_report({"Metadata":{"OS":{"Family":"alpine"}}},{},{"matches":True})["status"],"unavailable")

    def test_unsupported_architecture(self):
        i,r=self.fixture()
        with self.assertRaises(ValueError):
            c.derive(i,r,ID,"13","arm64")

    def test_bin_nmu_and_epoch_preserved(self):
        i,r=self.fixture()
        i["example"]={("1.0-1+b1","example","1.0-1","amd64")}
        i["example-common"]={("1:1.0-1","example","1.0-1","all")}
        out=c.derive(i,r,ID,"13","amd64")
        self.assertEqual(out["status"],"observed")
        contract=out["contracts"][0]
        self.assertEqual(contract["schema"],"appsec.source-build-target/v2")
        self.assertEqual({x["package"]:x["binary_version"] for x in contract["required_binaries"]},
                         {"example":"1.0-1+b1","example-common":"1:1.0-1"})

    def test_real_report_style_util_linux_versions(self):
        version="2.41.5-0+deb13u1"
        versions={"util-linux":version,"bsdutils":"1:"+version,
                  "login":"1:4.16.0-2+really"+version}
        index={p:{(v,"util-linux",version,"amd64")} for p,v in versions.items()}
        rows=[{"after_identity":[v,"util-linux",version,"amd64"],"after_occurrences":4} for v in versions.values()]
        out=c.derive(index,rows,ID,"13","amd64")
        self.assertEqual(out["status"],"observed")
        self.assertEqual({p["package"]:p["binary_version"] for p in out["contracts"][0]["required_binaries"]},versions)

    def test_previously_local_source_blocked(self):
        i={"example":{("1.0-1+zzappsec1","example","1.0-1+zzappsec1","amd64")}}
        rows=[{"after_identity":["1.0-1+zzappsec1","example","1.0-1+zzappsec1","amd64"],"after_occurrences":1}]
        self.assertEqual(c.derive(i,rows,ID,"13","amd64")["status"],"partial")
