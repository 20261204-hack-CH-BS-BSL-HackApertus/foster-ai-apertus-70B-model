import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from model import release, verify_files


class SnapshotTests(unittest.TestCase):
    def test_release_identity_and_shape(self):
        files = release()
        self.assertEqual(len(files), 13)
        self.assertEqual(sum(row['size'] for row in files.values()), 144644997492)

    def test_inventory_rejects_corruption_and_unlisted_files(self):
        payload = b'public fixture'
        inventory = {'shard': {'size': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}}
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'shard').write_bytes(payload)
            verify_files(root, inventory)
            (root / 'shard').write_bytes(b'x' * len(payload))
            with self.assertRaises(ValueError):
                verify_files(root, inventory)
            (root / 'shard').write_bytes(payload)
            (root / 'extra').touch()
            with self.assertRaises(ValueError):
                verify_files(root, inventory)
            (root / 'extra').unlink()
            (root / 'shard').unlink()
            (root / 'shard').symlink_to('/dev/null')
            with self.assertRaises(ValueError):
                verify_files(root, inventory)
