import os
import random
import tempfile
import unittest
from unittest import mock

from picus_report import signatures
from picus_report.api import Cancelled
from picus_report.client import PicusError

IDS = range(1, 121)
ROWS = [{"_aid": a, "_module_id": 1, "actionPreventionResult": "Not Blocked"} for a in IDS]


def truth(dev, a):
    rnd = random.Random(f"{dev}-{a}")
    if dev == 1:                           # neredeyse her aksiyonda kendi imzası
        return [{"id": a}] if rnd.random() < 0.95 else []
    if dev == 2:                           # seyrek
        return [{"id": a}] if rnd.random() < 0.05 else []
    return [{"id": 1000 + a % 3}] + ([{"id": a}] if a % 4 == 0 else [])      # ortak imzalar


class Service:
    def __init__(self, blocked=()):
        self.blocked = blocked

    def get(self, path, action_ids):
        dev, ids = int(path.split("/")[4]), [int(a) for a in action_ids.split(",")]
        assert len(ids) <= signatures.BATCH
        if dev in self.blocked:
            raise PicusError(405, path, "Human Verification")
        return list({s["id"]: s for a in ids for s in truth(dev, a)}.values())


@mock.patch.multiple(signatures, MAX_RPS=1e6, WINDOW_MAX=10 ** 6, BLOCK_WAIT=0)
class Signatures(unittest.TestCase):
    def check(self, sigs, dev):
        for a in IDS:
            self.assertCountEqual(sigs[dev, a], truth(dev, a), (dev, a))

    def test_owners_are_found(self):
        for dev in (1, 2, 3):
            sigs, errors, _ = signatures.fetch_signatures(Service(), ROWS, [(dev, "x")])
            self.check(sigs, dev)
            self.assertEqual(errors, [])

    def test_fewer_requests_than_one_by_one(self):
        for dev in (1, 2):
            _, _, info = signatures.fetch_signatures(Service(), ROWS, [(dev, "x")])
            self.assertLess(info["requests"], len(IDS) / 2)

    def test_blocked_device_does_not_stop_others(self):
        sigs, _, info = signatures.fetch_signatures(Service([1]), ROWS, [(1, "A"), (2, "B")])
        self.assertEqual(info["gave_up"], ["A"])
        self.assertTrue(all(sigs[1, a] is None for a in IDS))
        self.check(sigs, 2)

    def test_window_limit(self):
        with mock.patch.multiple(signatures, WINDOW=0.2, WINDOW_MAX=20):
            times, service = [], Service()
            get = service.get
            service.get = lambda *a, **k: times.append(signatures.time.time()) or get(*a, **k)
            sigs, _, _ = signatures.fetch_signatures(service, ROWS, [(3, "x")])
        self.check(sigs, 3)
        self.assertTrue(all(b - a >= 0.19 for a, b in zip(times, times[20:])))

    def test_cache_survives_cancel(self):
        def cancel(done, total, text, left):
            if done >= 50:
                raise Cancelled()

        with tempfile.TemporaryDirectory() as tmp:
            cache = os.path.join(tmp, "cache.json")
            with self.assertRaises(Cancelled):
                signatures.fetch_signatures(Service(), ROWS, [(2, "x")], cache, cancel)
            _, _, resumed = signatures.fetch_signatures(Service(), ROWS, [(2, "x")], cache)
            sigs, _, again = signatures.fetch_signatures(Service(), ROWS, [(2, "x")], cache)
        self.assertGreater(resumed["requests"], 0)
        self.assertEqual(again["requests"], 0)
        self.check(sigs, 2)


if __name__ == "__main__":
    unittest.main()
