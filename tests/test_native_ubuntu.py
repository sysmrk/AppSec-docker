import unittest
from unittest.mock import patch
from appsecctl import native_ubuntu as u

class UbuntuTrialTests(unittest.TestCase):
    def test_release_routing(self):
        self.assertTrue(u.supports({"Metadata":{"OS":{"Family":"ubuntu","Name":"24.04"}}}))
        self.assertFalse(u.supports({"Metadata":{"OS":{"Family":"ubuntu","Name":"22.04"}}}))
        self.assertFalse(u.supports({"Metadata":{"OS":{"Family":"debian","Name":"24.04"}}}))

    def test_signed_isolated_source(self):
        self.assertIn("noble-security main",u.DOWNLOAD)
        self.assertIn("ubuntu-archive-keyring.gpg",u.DOWNLOAD)
        self.assertIn('APT::Get::AllowUnauthenticated "false"',u.DOWNLOAD)
        self.assertIn("apt-get -s --no-remove",u.DOWNLOAD)
        self.assertIn("apt-get -s --no-remove upgrade",u.DOWNLOAD)
        self.assertIn("cmp -s",u.DOWNLOAD)
        self.assertIn("apt-get download",u.DOWNLOAD)
        self.assertNotIn("trixie",u.DOWNLOAD)

    def test_transient_apt_breakage_annotation(self):
        from appsecctl import native_apt
        line="Inst libc6 [2.39-0ubuntu1] (2.39-0ubuntu2 Ubuntu:24.04/noble-updates [amd64]) [libc-bin:amd64 ]\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        self.assertEqual(native_apt.changes(line,{"libc6":{"version":"2.39-0ubuntu1"}},allow_unchanged=True),{"libc6":{"before":"2.39-0ubuntu1","after":"2.39-0ubuntu2"}})
        with self.assertRaises(ValueError):
            native_apt.changes(line.replace("0 newly installed","1 newly installed"),{"libc6":{"version":"2.39-0ubuntu1"}},allow_unchanged=True)

    def test_multiple_transient_annotations(self):
        from appsecctl import native_apt
        line="Inst libext2fs2t64 [1.47.0-2.4~exp1ubuntu4] (1.47.0-2.4~exp1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64]) [e2fsprogs:amd64 on libext2fs2t64:amd64] [e2fsprogs:amd64 ]\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        self.assertEqual(native_apt.changes(line,{"libext2fs2t64":{"version":"1.47.0-2.4~exp1ubuntu4"}},allow_unchanged=True)["libext2fs2t64"]["after"],"1.47.0-2.4~exp1ubuntu4.1")
        with self.assertRaises(ValueError):
            native_apt.changes(line.replace("0 to remove","1 to remove"),{"libext2fs2t64":{"version":"1.47.0-2.4~exp1ubuntu4"}},allow_unchanged=True)

    def test_empty_transient_annotation(self):
        from appsecctl import native_apt
        line="Inst libncursesw6 [6.4+20240113-1ubuntu2] (6.4+20240113-1ubuntu2.2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        self.assertEqual(native_apt.changes(line,{"libncursesw6":{"version":"6.4+20240113-1ubuntu2"}},allow_unchanged=True)["libncursesw6"]["after"],"6.4+20240113-1ubuntu2.2")

    def test_disabled(self):
        with patch.object(u,"enabled",return_value=False),patch.object(u,"plan") as plan:
            self.assertEqual(u.attempt("image",{})[1]["status"],"blocked")
            plan.assert_not_called()
