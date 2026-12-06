import copy
import unittest

from appsecctl import vendor_verification as v

CVE = "CVE-2099-1234"
IMAGE = "sha256:" + "a" * 64
ARCHIVE = "b" * 64
SNAPSHOT = "c" * 64


def fixture():
    before, after = ("1.0-1", "curl", "1.0-1", "amd64"), ("2.0-1", "curl", "2.0-1", "amd64")
    row = {"package": "libcurl", "advisory_id": CVE, "before_occurrences": 1,
           "after_occurrences": 1, "before_identity": before, "after_identity": after,
           "source_version_change": "upgraded", "binary_version_change": "upgraded",
           "assessment": "same_release_fix_unknown", "thresholds": []}
    review = {"status": "observed", "candidate_image_id": IMAGE,
              "after_os_occurrences": 1, "rows": [row], "verified_fix_count": None}
    original = {"Metadata": {"OS": {"Family": "debian", "Name": "13.1"}},
                "_appsec": {"fix_discovery": {"status": "completed", "snapshot_sha256": SNAPSHOT,
                    "snapshot_source": v.TRACKER_URL, "snapshot_origin": "worker_https_download",
                    "findings": [{"scanner": "trivy", "package": "libcurl", "id": CVE,
                                  "installed_binary_version": before[0], "source_package": before[1],
                                  "installed_source_version": before[2],
                                  "vendor_release": {"status": "resolved", "fixed_version": "2.0-1"}}]}}}
    archive = {"binary_package": "libcurl", "binary_version": after[0], "source_package": after[1],
               "source_version": after[2], "architecture": after[3], "installed_identity_verified": True,
               "repository_release": "13", "repository_origin_status": v.STABLE,
               "archive_sha256": ARCHIVE}
    execution = {"native_candidate": {"candidate_image_id": IMAGE, "package_provenance": {"libcurl": archive}}}
    return review, original, execution


class VendorTests(unittest.TestCase):
    def test_signed_same_release_and_threshold_crossing(self):
        r, o, e = fixture()
        original = copy.deepcopy(r)
        result = v.attach(r, o, e)
        self.assertEqual(r, original)
        self.assertEqual(result["rows"][0]["vendor_verification"]["status"], "vendor_supported_fix")
        self.assertEqual(result["after_os_occurrences"], 1)
        self.assertIsNone(result["verified_fix_count"])
        self.assertEqual(result["vendor_verification"]["vendor_supported_still_reported_occurrences"], 1)
        self.assertEqual(result["vendor_verification"]["raw_after_os_without_vendor_supported_occurrences"], 0)

    def test_other_release_or_host_snapshot_not_counted(self):
        for origin in ("operator_host_snapshot", None):
            r, o, e = fixture()
            o["_appsec"]["fix_discovery"]["snapshot_origin"] = origin
            result = v.attach(r, o, e)
            self.assertEqual(result["rows"][0]["vendor_verification"]["status"], "vendor_threshold_lead")
            self.assertEqual(result["vendor_verification"]["raw_after_os_without_vendor_supported_occurrences"], 1)
        r, o, e = fixture()
        e["native_candidate"]["package_provenance"]["libcurl"]["repository_release"] = "14"
        self.assertEqual(v.attach(r, o, e)["rows"][0]["vendor_verification"]["status"], "unverified")

    def test_higher_same_release_trivy_threshold_conflict(self):
        r, o, e = fixture()
        r["rows"][0]["thresholds"] = [{"same_release": True, "threshold_met": False}]
        result = v.attach(r, o, e)
        self.assertEqual(result["rows"][0]["vendor_verification"]["status"], "conflicting_advisory")
        self.assertEqual(result["vendor_verification"]["vendor_supported_still_reported_occurrences"], 0)

    def test_missing_provenance_or_wrong_image(self):
        for field, value in (("installed_identity_verified", False), ("archive_sha256", "invalid"),
                             ("binary_version", "9.0"), ("architecture", "arm64")):
            r, o, e = fixture()
            e["native_candidate"]["package_provenance"]["libcurl"][field] = value
            self.assertEqual(v.attach(r, o, e)["rows"][0]["vendor_verification"]["status"], "unverified")
        r, o, e = fixture()
        e["native_candidate"]["candidate_image_id"] = "sha256:" + "d"*64
        self.assertEqual(v.attach(r, o, e)["rows"][0]["vendor_verification"]["status"], "unverified")

    def test_new_multiplicity_is_not_credited_as_remediation(self):
        r, o, e = fixture()
        r["after_os_occurrences"] = r["rows"][0]["after_occurrences"] = 2
        result = v.attach(r, o, e)
        self.assertEqual(result["vendor_verification"]["vendor_supported_still_reported_occurrences"], 1)
        self.assertEqual(result["vendor_verification"]["raw_after_os_without_vendor_supported_occurrences"], 1)

    def test_scanner_disappearance_not_subtracted_twice(self):
        r, o, e = fixture()
        r["after_os_occurrences"] = r["rows"][0]["after_occurrences"] = 0
        result = v.attach(r, o, e)
        self.assertEqual(result["vendor_verification"]["vendor_supported_original_occurrences"], 1)
        self.assertEqual(result["vendor_verification"]["vendor_supported_still_reported_occurrences"], 0)
        self.assertEqual(result["vendor_verification"]["raw_after_os_without_vendor_supported_occurrences"], 0)

    def test_curl_exact_backport_is_only_a_lead(self):
        r, o, e = fixture()
        row = r["rows"][0]
        row["before_identity"] = ("8.14.1-1", "curl", "8.14.1-1", "amd64")
        row["after_identity"] = ("8.21.0-2~bpo13+1", "curl", "8.21.0-2~bpo13+1", "amd64")
        o["_appsec"]["fix_discovery"]["findings"] = []
        p = e["native_candidate"]["package_provenance"]["libcurl"]
        p.update(binary_version=row["after_identity"][0], source_version=row["after_identity"][2],
                 repository_origin_status=v.BACKPORT, approved_index_digest_matched=True)
        candidate = {"status": "signed_binary_found", "package": "libcurl", "candidate": p["binary_version"],
                     "source_package": "curl", "source_version": p["source_version"], "architecture": "amd64",
                     "installed_source_version": row["before_identity"][2], "sha256": ARCHIVE}
        finding = {"id": CVE, "package": "libcurl", "installed_binary_version": row["before_identity"][0],
                   "installed_source_version": row["before_identity"][2], "upstream": {
                       "category": "UPSTREAM_REMEDIATION_LEAD", "original_affected": True, "candidate_affected": False}}
        catalog = {"status": "completed", "suite": "trixie-backports", "candidates": [candidate],
                   "curl_upstream_review": {"status": "completed", "feed_url": v.CURL_URL,
                       "snapshot_sha256": SNAPSHOT, "original_upstream": "8.14.1", "candidate_upstream": "8.21.0",
                       "advisory_evidence": [finding]}}
        e["native_plan"] = {"binary_discovery": catalog}
        result = v.attach(r, o, e)
        self.assertEqual(result["rows"][0]["vendor_verification"]["status"], "upstream_fix_lead")
        self.assertEqual(result["vendor_verification"]["raw_after_os_without_vendor_supported_occurrences"], 1)
        finding["upstream"]={"category":"UPSTREAM_BOTH_AFFECTED","original_affected":True,
                              "candidate_affected":True}
        result=v.attach(r,o,e)
        self.assertEqual(result["rows"][0]["vendor_verification"]["status"],"upstream_still_affected")
        self.assertEqual(result["residual_review"]["by_reason"],{"upstream_still_affected":1})
        self.assertEqual(result["after_os_occurrences"],1)
        self.assertEqual(result["vendor_verification"]["vendor_supported_still_reported_occurrences"],0)
        candidate["sha256"] = "d"*64
        self.assertEqual(v.attach(r, o, e)["rows"][0]["vendor_verification"]["status"], "unverified")


if __name__ == "__main__":
    unittest.main()
