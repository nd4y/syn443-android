import subprocess
import unittest
from unittest.mock import patch

import run_support_bundle_smoke as smoke


class PassiveInventoryTest(unittest.TestCase):
    def test_only_a_new_bundle_directory_is_permitted(self):
        for before in (set(), {'existing'}, {'support-bundles'}):
            smoke.verify_inventory(before, before, 'unknown')
            smoke.verify_inventory(before, before | {'support-bundles'}, 'true')

    @patch.object(smoke, 'stopped_flag', return_value='false')
    def test_added_work_state_and_lost_files_remain_fatal_and_anonymous(self, flag):
        added = {'support-bundles', 'vpn-config.enc.new', 'vpn-intent.json.bak',
                 'androidx.work.workdb', 'androidx.work.workdb-wal', 'androidx.work.workdb-shm',
                 'engine-owner.lock', 'login', 'managed-policy.enc', 'sensitive-name'}
        with self.assertRaises(AssertionError) as failure:
            smoke.verify_inventory({'old-name'}, added, 'true')
        self.assertEqual(str(failure.exception),
                         'diagnostics_initialized_identity_or_vpn '
                         'added=engine=1,identity=1,other=1,policy=1,vpn_state=2,work_db=3 '
                         'removed=other=1 stopped=true->false')
        for before, after in ((set(), {'androidx.work.workdb-journal'}),
                              ({'only-removed'}, set()),
                              (set(), {'support-bundles.bak'})):
            with self.assertRaises(AssertionError):
                smoke.verify_inventory(before, after, 'unknown')

    @patch.object(smoke, 'adb')
    def test_optional_system_evidence_fails_closed_without_raw_output(self, adb):
        for raw, expected in ((b'User 0: stopped=true notLaunched=true\n', 'true'),
                              (b'User 0: stopped=false\n', 'false'),
                              (b'User 0: stopped=untrusted-value\n', 'unknown')):
            adb.return_value = subprocess.CompletedProcess([], 0, stdout=raw)
            self.assertEqual(expected, smoke.stopped_flag())
        adb.side_effect = subprocess.TimeoutExpired('diagnostic', 5)
        with self.assertRaisesRegex(AssertionError, 'added=other=1 removed=none stopped=unknown->unknown'):
            smoke.verify_inventory(set(), {'new'}, 'unknown')
