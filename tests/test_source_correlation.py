import unittest
from appsecctl import source_correlation as c


def report(rows):
    return {"Results":[{"Class":"os-pkgs","Type":"debian",
        "Packages":[{"Name":n,"Version":"1.0","SrcName":s,"SrcVersion":"1.0","Arch":"amd64"} for n,s,_ in rows],
        "Vulnerabilities":[{"PkgName":n,"InstalledVersion":"1.0","VulnerabilityID":v}
                           for n,s,ids in rows for v in ids]}]}


class CorrelationTests(unittest.TestCase):
    def test_binary_duplication_and_source_migration(self):
        a=report([("libc6","glibc",["CVE-2026-1234"]),("libgcc-s1","gcc-14",["CVE-2026-1235"])])
        b=report([("libc6","glibc",["CVE-2026-1234"]),
                  ("libc-extra","glibc",["CVE-2026-1234"]),
                  ("libgcc-s1","gcc-16",[])])
        result=c.compare(a,b)
        self.assertEqual(result["status"],"observed")
        self.assertEqual(result["new_advisory_ids"],[])
        self.assertEqual(result["new_binary_occurrences_existing_advisory"],1)
        self.assertEqual(result["before_source_advisory_pairs"],2)
        self.assertEqual(result["after_source_advisory_pairs"],1)
        self.assertEqual(result["source_migrations"][0]["after_source"],"gcc-16")
        self.assertIsNone(result["verified_fix_count"])

    def test_missing_source_stays_unknown(self):
        a=report([("libtest","test",["CVE-2026-1234"])])
        b=report([("libtest","test",["CVE-2026-1234"])])
        del b["Results"][0]["Packages"][0]["SrcVersion"]
        result=c.compare(a,b)
        self.assertEqual(result["status"],"partial_source_mapping")
        self.assertEqual(result["after_unmapped_occurrences"],1)
        self.assertIsNone(result["verified_fix_count"])
