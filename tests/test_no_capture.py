"""An interval in which zeek wrote nothing must not look like one in which nothing happened."""
import contextlib
import io
import os
import unittest

import resolve
from _fixture import offline_state


class NoCapture(unittest.TestCase):
    def run_with_log_age(self, mtime):
        state = offline_state(self)
        (state / "cursor").write_text("5000")
        os.utime(resolve.ZEEK / "ssl.log", (mtime, mtime))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(resolve.main(), 0)
        return err.getvalue()

    def test_said_when_no_log_was_written(self):
        self.assertIn("no zeek log was written since 5000", self.run_with_log_age(4000))

    def test_silent_when_a_log_was_written(self):
        self.assertNotIn("no zeek log", self.run_with_log_age(6000))


if __name__ == "__main__":
    unittest.main()
