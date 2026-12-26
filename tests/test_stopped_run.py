"""A run stopped part way keeps the domains it resolved, and two runs never write the same intervals."""
import fcntl
import json
import unittest
from unittest import mock

import resolve
from _fixture import offline_state, rows


class StoppedRun(unittest.TestCase):
    def test_resolved_domains_survive_a_stop(self):
        state = offline_state(self)
        (resolve.ZEEK / "ssl.log").write_text("".join(
            json.dumps({"ts": 1000.0, "server_name": f"www.{n}.org", "id.resp_h": "192.0.2.1"}) + "\n"
            for n in ("example-a", "example-b", "example-c")))
        real, asked = resolve.resolve, []

        def stopped_at_third(domain, *a):
            asked.append(domain)
            if len(asked) == 3:
                raise KeyboardInterrupt
            return real(domain, *a)

        with mock.patch.object(resolve, "SAVE_EVERY", 1), mock.patch.object(resolve, "resolve", stopped_at_third):
            with self.assertRaises(KeyboardInterrupt):
                resolve.main()
        self.assertEqual(sorted(json.loads((state / "entities.json").read_text())), ["example-a.org", "example-b.org"])
        self.assertEqual(resolve.main(), 0)
        self.assertEqual(len(rows(state)), 3)

    def test_a_second_run_does_nothing(self):
        state = offline_state(self)
        with open(state / "lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(resolve.main(), 0)
            self.assertFalse((state / "web-entities.jsonl").exists())
        self.assertEqual(resolve.main(), 0)
        self.assertEqual(len(rows(state)), 1)


if __name__ == "__main__":
    unittest.main()
