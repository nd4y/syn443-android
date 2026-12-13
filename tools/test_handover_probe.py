"""Synthetic, offline handover observations for the public evidence predicates."""
from copy import deepcopy
import unittest

from handover_probe import authorized, confirm_probe, ready


CONFIG = "ab" * 32
MAX_SAFE = (1 << 53) - 1
DEFAULT = "0.0.0.0/0 -> 0.0.0.0 tun2 mtu 0"
HOST = "1.2.3.4/32"
TUN = ("tun2", DEFAULT)


def observation(transport="CELLULAR", generation=1, previous_epoch=0, revision=1, epoch=1):
    expected = dict(generation=generation, previous_epoch=previous_epoch, transport=transport,
                    revision=revision, expected_config=CONFIG)
    status = dict(phase="Online", desiredOn=True, generation=generation, networkEpoch=epoch,
                  engineActive=True, engineStateKnown=True, configRevision=CONFIG,
                  physicalLink=dict(transport=transport, ipv4Default=True, ipv4Address=True),
                  policy=dict(phase="committed", activeRevision=revision),
                  routeHealth=dict(measurementRevision=CONFIG))
    auth = dict(phase="POLICY_CACHED", assignedPolicy=dict(
        phase="committed", revision=revision, runtimeAuthorized=True, candidateValidated=False,
    ))
    return dict(**expected, before=status, after=deepcopy(status), auth=auth, tun_before=TUN,
                tun_after=TUN, remote_ip="1.2.3.4", http_status=204, tls_verify=0, curl_exit=0)


def eligible(sample, side):
    return ready(sample[side], generation=sample["generation"], previous_epoch=sample["previous_epoch"],
                 revision=sample["revision"], transport=sample["transport"],
                 expected_config=sample["expected_config"])


class HandoverProbeTest(unittest.TestCase):
    def test_initial_and_later_epochs_without_mutating_observations(self):
        for sample in (observation(generation=0), observation("WIFI", MAX_SAFE, 3, MAX_SAFE, MAX_SAFE)):
            sample["after"]["testHealth"] = False
            sample["after"]["policy"]["candidateRevision"] = None
            original = deepcopy(sample)
            self.assertIs(authorized(sample["auth"], sample["revision"]), True)
            self.assertIs(eligible(sample, "before"), True)
            self.assertIs(eligible(sample, "after"), True)
            self.assertIs(confirm_probe(**sample), True)
            self.assertEqual(sample, original)

    def test_both_snapshots_require_every_live_fact(self):
        fields = {
            "phase": ("Connecting", "Degraded", None),
            "generation": (0, 2, True, 1.0),
            "desiredOn": (False, 1, "true"),
            "engineActive": (False, 1),
            "engineStateKnown": (False, 1),
            "networkEpoch": (0, -1, MAX_SAFE + 1, True, 1.0),
            "configRevision": ("cd" * 32, CONFIG.upper()),
            "physicalLink": (None, [], {}),
            "physicalLink.transport": ("WIFI", "OTHER"),
            "physicalLink.ipv4Default": (False, 1),
            "physicalLink.ipv4Address": (False, 1),
            "policy": (None, [], {}),
            "policy.phase": ("prepared", "applying", "rolled_back", None),
            "policy.activeRevision": (0, 2, True, 1.0),
            "routeHealth": (None, [], {}),
            "routeHealth.measurementRevision": ("cd" * 32, CONFIG.upper()),
        }
        for side in ("before", "after"):
            for path, bad in fields.items():
                for value in (*bad, ...):
                    with self.subTest(side=side, field=path, value=value):
                        sample = observation()
                        target = sample[side]
                        *parents, key = path.split(".")
                        for name in parents:
                            target = target[name]
                        if value is ...:
                            del target[key]
                        else:
                            target[key] = value
                        self.assertIs(eligible(sample, side), False)
                        self.assertIs(confirm_probe(**sample), False)

    def test_synthetic_health_and_non_boolean_lookalikes_are_rejected(self):
        for side in ("before", "after"):
            for value in (True, 0, None, "false"):
                sample = observation()
                sample[side]["testHealth"] = value
                self.assertIs(eligible(sample, side), False)
                self.assertIs(confirm_probe(**sample), False)

    def test_candidate_on_either_side_invalidates_a_committed_assignment(self):
        for side in ("before", "after"):
            for candidate in (0, 1, 2, False, ""):
                sample = observation()
                sample[side]["policy"]["candidateRevision"] = candidate
                self.assertIs(eligible(sample, side), False)
                self.assertIs(confirm_probe(**sample), False)

    def test_two_valid_snapshots_from_different_epochs_are_not_one_probe(self):
        sample = observation(previous_epoch=5, epoch=6)
        sample["after"]["networkEpoch"] = 7
        self.assertIs(eligible(sample, "before"), True)
        self.assertIs(eligible(sample, "after"), True)
        self.assertIs(confirm_probe(**sample), False)

    def test_matching_invalid_expectations_do_not_authorize_measurement(self):
        for key, bad in {
            "transport": ("OTHER", "LTE", "wifi", None, []),
            "generation": (-1, MAX_SAFE + 1, True, 1.0),
            "previous_epoch": (-1, 1, 2, False, 0.0),
            "revision": (0, MAX_SAFE + 1, True, 1.0),
        }.items():
            for value in bad:
                with self.subTest(key=key, value=value):
                    sample = observation(**{key: value})
                    self.assertIs(eligible(sample, "before"), False)
                    self.assertIs(confirm_probe(**sample), False)
                    if key == "revision":
                        self.assertIs(authorized(sample["auth"], value), False)

    def test_digest_is_pinned_and_canonical(self):
        for digest in (None, [], "a" * 63, "a" * 65, "g" * 64, CONFIG.upper(), CONFIG + "\n"):
            sample = observation()
            sample["expected_config"] = digest
            for side in ("before", "after"):
                sample[side]["configRevision"] = digest
                sample[side]["routeHealth"]["measurementRevision"] = digest
            self.assertIs(confirm_probe(**sample), False)
        self.assertIs(confirm_probe(**dict(observation(), expected_config="cd" * 32)), False)

    def test_only_the_current_committed_assignment_is_usable(self):
        for bad in (None, [], {}, {"phase": "REFRESHING"}, {"assignedPolicy": []}):
            self.assertIs(authorized(bad, 1), False)
            self.assertIs(confirm_probe(**dict(observation(), auth=bad)), False)
        for key, bad in {
            "phase": ("applying", "rolled_back", "degraded"),
            "revision": (2, True, 1.0),
            "runtimeAuthorized": (False, 1),
            "candidateValidated": (True, 0),
        }.items():
            for value in (*bad, ...):
                sample = observation()
                policy = sample["auth"]["assignedPolicy"]
                if value is ...:
                    del policy[key]
                else:
                    policy[key] = value
                self.assertIs(authorized(sample["auth"], 1), False)
                self.assertIs(confirm_probe(**sample), False)
        sample = observation()
        sample["auth"].update(phase="REFRESHING", reason="TRANSPORT")
        self.assertIs(authorized(sample["auth"], 1), False)
        self.assertIs(confirm_probe(**sample), False)

    def test_only_successful_verified_204_is_admitted(self):
        for field, bad in {
            "http_status": (200, 203, 205, 302, "204", 204.0, True),
            "tls_verify": (1, -1, "0", 0.0, False),
            "curl_exit": (1, -1, "0", 0.0, False),
            "remote_ip": ("0.0.0.0", "192.0.2.1", "224.0.0.1", "2001:db8::1",
                          "1.2.3.256", "1.2.3.4/32", "1.2.3.4 ", 1, True),
            "before": ({}, []),
            "after": ({}, []),
        }.items():
            for value in (*bad, None):
                with self.subTest(field=field, value=value):
                    self.assertIs(confirm_probe(**dict(observation(), **{field: value})), False)

    def test_both_route_tables_must_cover_the_same_remote_through_the_same_tun(self):
        for side in ("tun_before", "tun_after"):
            for bad in (None, (), (None, DEFAULT), ("tun2", None), list(TUN), ("tun2", DEFAULT, ""),
                        ("tun3", DEFAULT.replace("tun2", "tun3")), ("tun2", ""), ("tun2", "::/0 tun2"),
                        ("tun2", "1.2.3.5/32 tun2"), ("tun2", "1.2.3.0/24 tun20"),
                        ("tun2", DEFAULT + ", 1.2.3.4/33 throw"), ("tun2", DEFAULT + ", malformed"),
                        ("tun2", DEFAULT + ", " + HOST + " -> invalid tun2")):
                with self.subTest(side=side, route=bad):
                    self.assertIs(confirm_probe(**dict(observation(), **{side: bad})), False)
        for name in ("", "tun", "tun2x", "tun2 ", "other"):
            pair = (name, f"{HOST} {name}")
            self.assertIs(confirm_probe(**dict(observation(), tun_before=pair, tun_after=pair)), False)

    def test_deny_or_other_interface_at_winning_prefix_in_either_order(self):
        for blocked in (f"throw {HOST}", f"{HOST} unreachable mtu 0", f"{HOST} prohibit tun2",
                        f"{HOST} blackhole", f"{HOST} tun3", f"{HOST} tun2 extra"):
            for allow in (DEFAULT, f"{HOST} tun2"):
                for routes in ((allow, blocked), (blocked, allow)):
                    pair = ("tun2", ", ".join(routes))
                    self.assertIs(confirm_probe(**dict(observation(), tun_before=pair)), False)
                    self.assertIs(confirm_probe(**dict(observation(), tun_after=pair)), False)

    def test_specific_allow_wins_independently_of_unrelated_routes_and_order(self):
        routes = ("::/0 unreachable mtu 0", "1.2.3.0/24 throw", "1.2.3.5/32 tun3",
                  f"{HOST} tun2", f"{HOST} -> 0.0.0.0 tun2 mtu 0")
        before = ("tun2", ", ".join(routes))
        after = ("tun2", ", ".join(reversed(routes)))
        self.assertIs(confirm_probe(**dict(observation(), tun_before=before, tun_after=after)), True)
