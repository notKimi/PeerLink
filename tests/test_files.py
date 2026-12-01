import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from types import SimpleNamespace
from unittest.mock import patch

from peerlink.files import FileReceiver


class FileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "received"
        self.root.mkdir()
        self.state = Path(self.temp.name) / "state"
        self.receiver = FileReceiver(self.state, {"data": self.root}, {"alice": {"data"}})
        self.transfer = str(uuid4())
        self.data = b"hello world"
        self.declaration = {"transfer_id": self.transfer, "destination_root_id": "data",
            "destination_relative_directory": "", "files": [{"relative_path": "case/input.dat",
            "size_bytes": len(self.data), "sha256": hashlib.sha256(self.data).hexdigest()}]}

    def call(self, operation, **extra):
        return self.receiver.handle("alice", "upload_" + operation, {"transfer_id": self.transfer, **extra})

    def create(self):
        self.assertTrue(self.receiver.handle("alice", "upload_create", self.declaration)["ok"])

    def test_restart_resume_retry_verify_and_publish(self):
        self.create()
        self.assertTrue(self.call("chunk", file_id="0", offset=0, data_bytes=self.data[:5])["ok"])
        self.receiver = FileReceiver(self.state, {"data": self.root}, {"alice": {"data"}})
        self.assertEqual(self.call("offset", file_id="0")["data"]["offset"], 5)
        self.assertTrue(self.call("chunk", file_id="0", offset=0, data_bytes=self.data[:5])["ok"])
        self.assertFalse(self.call("chunk", file_id="0", offset=0, data_bytes=b"other")["ok"])
        self.assertTrue(self.call("chunk", file_id="0", offset=5, data_bytes=self.data[5:])["ok"])
        self.assertTrue(self.call("finalize")["ok"])
        self.assertTrue(self.call("promote")["ok"])
        self.assertTrue(self.call("promote")["ok"])
        self.assertEqual((self.root / self.transfer / "case/input.dat").read_bytes(), self.data)

    def test_denial_and_grant_revocation(self):
        self.create()
        self.assertFalse(self.receiver.handle("bob", "upload_status", {"transfer_id": self.transfer})["ok"])
        self.receiver.grants.clear()
        self.assertFalse(self.call("status")["ok"])

    def test_traversal_and_duplicate_rejected(self):
        self.declaration["files"][0]["relative_path"] = "../escape"
        self.assertFalse(self.receiver.handle("alice", "upload_create", self.declaration)["ok"])
        self.declaration["files"][0]["relative_path"] = "CON.dat"
        self.assertFalse(self.receiver.handle("alice", "upload_create", self.declaration)["ok"])

    def test_digest_failure_and_preexisting_destination(self):
        self.create()
        self.assertTrue(self.call("chunk", file_id="0", offset=0, data_bytes=b"x" * len(self.data))["ok"])
        self.assertFalse(self.call("finalize")["ok"])
        self.assertFalse(self.call("promote")["ok"])

    def test_existing_destination_is_preserved(self):
        self.create()
        self.call("chunk", file_id="0", offset=0, data_bytes=self.data)
        self.call("finalize")
        destination = self.root / self.transfer
        destination.mkdir()
        (destination / "existing").write_text("preserve")
        self.assertFalse(self.call("promote")["ok"])
        self.assertEqual((destination / "existing").read_text(), "preserve")

    def test_capabilities_list_idempotency_and_bounds(self):
        capabilities = self.receiver.handle_data("alice", "upload_capabilities", {})
        self.assertTrue(capabilities["binary_chunks"])
        self.assertEqual(capabilities["allowed_root_ids"], ["data"])
        self.create()
        self.create()
        listed = self.receiver.handle_data("alice", "upload_list", {})["sessions"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["transfer_id"], self.transfer)
        self.receiver.max_total_bytes = len(self.data)
        self.declaration["transfer_id"] = str(uuid4())
        self.assertFalse(self.receiver.handle("alice", "upload_create", self.declaration)["ok"])

    def test_temporary_name_collision_preserves_both_files(self):
        names = [".peerlink-" + self.transfer + "-1", "payload"]
        contents = [b"first declared file", b"second declared file"]
        self.declaration["files"] = [{"relative_path": name, "size_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest()} for name, content in zip(names, contents)]
        self.create()
        for index, content in enumerate(contents):
            self.assertTrue(self.call("chunk", file_id=str(index), offset=0, data_bytes=content)["ok"])
        self.assertTrue(self.call("finalize")["ok"])
        self.assertTrue(self.call("promote")["ok"])
        for name, content in zip(names, contents):
            self.assertEqual((self.root / self.transfer / name).read_bytes(), content)

    def test_overlap_and_malformed_payload(self):
        with self.assertRaises(ValueError):
            FileReceiver(self.root / "state", {"data": self.root}, {"alice": {"data"}})
        for payload in ({}, {"transfer_id": self.transfer, "destination_root_id": "data",
                               "destination_relative_directory": "", "files": [None]}, []):
            with self.assertRaises(ValueError):
                self.receiver.handle_data("alice", "upload_create", payload)

    def test_terminal_cleanup_releases_quota(self):
        self.receiver.max_total_bytes = len(self.data)
        self.create()
        with self.assertRaises(ValueError):
            self.receiver.cleanup(self.transfer)
        self.call("cancel")
        self.receiver.cleanup(self.transfer)
        self.receiver.cleanup(self.transfer)
        self.assertFalse((self.state / self.transfer).exists())
        self.transfer = str(uuid4())
        self.declaration["transfer_id"] = self.transfer
        self.create()

    def test_existing_symlink_blocks_nested_creation(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        link = self.state / "link"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except OSError as error:
            if os.name != "nt" or error.winerror != 1314:
                raise
            # Windows can create a directory junction without symlink privilege.
            import _winapi
            _winapi.CreateJunction(str(outside), str(link))
        with self.assertRaises(ValueError):
            FileReceiver(link / "must-not-exist", {"data": self.root}, {"alice": {"data"}})
        self.assertFalse((outside / "must-not-exist").exists())

    def test_reparse_component_is_rejected_before_creating_children(self):
        link = self.state / "reparse"
        link.mkdir()
        original_lstat = Path.lstat

        def lstat(path):
            if path == link:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=1024)
            return original_lstat(path)

        with patch.object(Path, "lstat", lstat):
            with self.assertRaises(ValueError):
                FileReceiver(link / "must-not-exist", {"data": self.root}, {"alice": {"data"}})
        self.assertFalse((link / "must-not-exist").exists())


if __name__ == "__main__":
    unittest.main()
