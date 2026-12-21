import unittest

from enrollment_fixture import CapabilityHead, canonical, digest


class FixtureCapabilityTest(unittest.TestCase):
    required = ['engine-config.v1', 'policy.keybound.v2', 'tun.lease.v1']

    def test_enrollment_and_upgrade_preserve_legacy_and_body_check_boundaries(self):
        previous = self.required + [f'fixture.feature-{i}' for i in range(13)]
        current = previous + ['route.xhttp.xmux.v1']
        enrolled = CapabilityHead('fixture-fresh', current)
        self.assertEqual(enrolled.respond('GET', None)['capabilities'], sorted(current))

        existing = CapabilityHead('fixture-existing', previous)
        before = existing.respond('GET', None)
        upgrade = {'requestId': digest(b'fixture-xmux-upgrade'), 'previousHash': before['hash'],
                   'capabilities': current}
        body = canonical(upgrade)
        accepted = existing.respond('POST', body)
        self.assertEqual(accepted['version'], 1)
        self.assertEqual(accepted, existing.respond('POST', body))
        self.assertEqual(existing.respond('GET', None)['capabilities'], sorted(current))

        current = current + ['route.https-body.v1']
        next_body = canonical(dict(upgrade, requestId=digest(b'fixture-body-upgrade'),
                                   previousHash=accepted['hash'], capabilities=current))
        accepted = existing.respond('POST', next_body)
        self.assertEqual(accepted['version'], 2)
        self.assertEqual(accepted, existing.respond('POST', next_body))
        self.assertEqual(existing.respond('GET', None)['capabilities'], sorted(current))
        with self.assertRaises(AssertionError):
            CapabilityHead('fixture-unapproved', previous + ['network.cellular-detection.v1'])
        oversized = current + ['fixture.overflow']
        with self.assertRaises(AssertionError):
            CapabilityHead('fixture-oversized', oversized)
        with self.assertRaises(AssertionError):
            existing.respond('POST', canonical(dict(upgrade, requestId=digest(b'fixture-overflow'),
                                                    previousHash=accepted['hash'], capabilities=oversized)))
        self.assertEqual(existing.respond('GET', None)['capabilities'], sorted(current))

    def test_snapshot_extension_replay_and_isolation(self):
        first = CapabilityHead('fixture-one', self.required)
        other = CapabilityHead('fixture-two', self.required)
        before = first.respond('GET', None)
        self.assertNotEqual(before['authorityHash'], other.respond('GET', None)['authorityHash'])
        self.assertEqual(digest(canonical(sorted(self.required))), before['hash'])
        wanted = sorted(self.required + ['decision.bundle.v1'])
        change = {'requestId': digest(b'fixture-one-operation'), 'previousHash': before['hash'],
                  'capabilities': wanted}
        body = canonical(change)
        accepted = first.respond('POST', body)
        self.assertEqual(accepted, first.respond('POST', body))
        self.assertEqual(accepted['hash'], digest(canonical(wanted)))
        self.assertEqual(accepted['version'], 1)
        self.assertEqual(first.respond('GET', None)['capabilities'], wanted)
        self.assertEqual(other.respond('GET', None)['version'], 0)
        for invalid in (dict(change, requestId=digest(b'outdated')),
                        dict(change, capabilities=self.required),
                        dict(change, requestId=digest(b'remove'), previousHash=accepted['hash'],
                             capabilities=self.required)):
            with self.assertRaises(AssertionError):
                first.respond('POST', canonical(invalid))
        self.assertEqual(len(first.receipts), 1)


if __name__ == '__main__':
    unittest.main()
