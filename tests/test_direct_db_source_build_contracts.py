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

    def test_bin_nmu_and_local_version_blocked(self):
        i,r=self.fixture()
        i["example"]={("1.0-1+b1","example","1.0-1","amd64")}
        self.assertEqual(c.derive(i,r,ID,"13","amd64")["status"],"partial")
