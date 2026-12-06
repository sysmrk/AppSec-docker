"""Regression tests for curl advisory metadata; never grants fix credit."""
import unittest
from appsecctl import upstream_curl


class CurlAdvisoryMetadataTests(unittest.TestCase):
    def test_official_component_and_fix_commit(self):
        commit="ab3bb8cd8be8f9d4acb97da0418abc279182041e"
        rec={"database_specific":{"affects":"tool","severity":"Low"},
             "affected":[{"ranges":[{"type":"GIT","repo":"https://github.com/curl/curl.git",
                                      "events":[{"fixed":commit}]}]}]}
        self.assertEqual(upstream_curl.advisory_metadata(rec),
                         {"upstream_component_scope":"tool","upstream_severity":"Low",
                          "upstream_fix_commits":[commit]})

    def test_unrecognized_metadata_and_nonofficial_git_repo(self):
        rec={"database_specific":{"affects":"unknown","severity":"invalid"},
             "affected":[{"ranges":[{"type":"GIT","repo":"https://example.com/curl",
                                      "events":[{"fixed":"a"*40}]}]}]}
        self.assertEqual(upstream_curl.advisory_metadata(rec),
                         {"upstream_component_scope":None,"upstream_severity":None,
                          "upstream_fix_commits":[]})

    def test_missing_metadata(self):
        self.assertEqual(upstream_curl.advisory_metadata({})["upstream_fix_commits"],[])
