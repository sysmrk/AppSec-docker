import importlib.util
from pathlib import Path
import unittest
from appsecctl import source_advisory_evidence as evidence

spec=importlib.util.spec_from_file_location("reference",Path(__file__).resolve().parents[1]/"scripts/source-reference-patches.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SourceReferenceTests(unittest.TestCase):
    def test_explicit_mapping(self):
        patches=[("a.patch","a"*64,b"patch")]
        data={"schema":"appsec.source-advisory-map/v1","associations":[{"cve":"CVE-2024-12345","patch":"a.patch"}]}
        self.assertEqual(m.mapping(data,patches),data["associations"])
        for rows in ([],[{"cve":"CVE-2024-12345","patch":"other.patch"}],data["associations"]*2):
            with self.assertRaises(ValueError):
                m.mapping({**data,"associations":rows},patches)

    def test_findings_stay_scoped(self):
        rows=[{"PkgName":"libx","VulnerabilityID":"CVE-2024-12345","InstalledVersion":"1","Severity":"HIGH"}]
        report={"Results":[{"Class":"os-pkgs","Type":"debian","Vulnerabilities":rows}]}
        self.assertEqual(evidence.findings(report,{"libx"},"1",{"CVE-2024-12345"})[("libx","CVE-2024-12345")],1)
        with self.assertRaises(ValueError):
            evidence.findings(report,{"libx"},"2",{"CVE-2024-12345"})
