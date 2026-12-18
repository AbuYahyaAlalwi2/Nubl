import tempfile
import unittest
from pathlib import Path

from core.single_instance import acquire_single_instance_lock


class SingleInstanceTests(unittest.TestCase):
    def test_only_one_lock_holder_and_lock_can_be_reacquired(self):
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / "nubl.lock"
            first_lock = acquire_single_instance_lock(lock_path)
            self.assertIsNotNone(first_lock)
            try:
                self.assertIsNone(acquire_single_instance_lock(lock_path))
            finally:
                first_lock.unlock()

            next_lock = acquire_single_instance_lock(lock_path)
            self.assertIsNotNone(next_lock)
            next_lock.unlock()


if __name__ == "__main__":
    unittest.main()
