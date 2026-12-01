import hashlib
import tempfile
import unittest
from pathlib import Path
from appsecctl import apt_provenance as p


class ProvenanceTests(unittest.TestCase):
    def test_exact_hash_and_installed_source_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            archive=Path(directory)/"test.deb"
            archive.write_bytes(b"fixture")
            updates={"libtest:amd64":{"before":"1.0-1","after":"2.0-1+b1"}}
            digest=hashlib.sha256(archive.read_bytes()).hexdigest()
            def run(args, timeout):
                self.assertEqual(args[0],"dpkg-deb")
                return "libtest\t2.0-1+b1\tamd64\ttest (2.0-1)\n"
            records=p.archive_manifest(directory,updates,{archive.name:digest},run,{"libtest:amd64":digest})
            self.assertEqual(records["libtest:amd64"]["source_version"],"2.0-1")
            self.assertTrue(records["libtest:amd64"]["approved_index_digest_matched"])
            self.assertFalse(records["libtest:amd64"]["installed_identity_verified"])
            verified=p.verify_installed(records,"libtest:amd64\t2.0-1+b1\tamd64\ttest\t2.0-1\tinstalled\n")
            self.assertTrue(verified["libtest:amd64"]["installed_identity_verified"])
            with self.assertRaises(ValueError):
                p.verify_installed(records,"libtest:amd64\t2.0-1+b1\tamd64\twrong\t2.0-1\tinstalled\n")
            with self.assertRaises(ValueError):
                p.archive_manifest(directory,updates,{archive.name:digest},run,{"libtest:amd64":"b"*64})
            with self.assertRaises(ValueError):
                p.verify_installed(records,"")
            archive.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError,"Archive content digest mismatch"):
                p.archive_manifest(directory,updates,{archive.name:digest},run,{"libtest:amd64":digest})
