import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.forward_suricata_eve import EveForwarder


class ForwardSuricataTests(unittest.TestCase):
    def test_forwards_new_flow_lines_and_persists_cursor(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            eve_path = Path(temp_dir) / "eve.json"
            state_path = Path(temp_dir) / "cursor.json"
            eve_path.write_text('{"event_type":"stats"}\n', encoding="utf-8")
            forwarder = EveForwarder(
                eve_path,
                "https://collector.example.test/api/ingest/suricata",
                "test-ingest-token",
                state_path,
            )
            self.assertEqual(forwarder.poll_once(), 0)

            event = {
                "event_type": "flow",
                "src_ip": "192.0.2.3",
                "dest_ip": "198.51.100.5",
                "proto": "TCP",
            }
            with eve_path.open("a", encoding="utf-8") as eve_file:
                eve_file.write(json.dumps(event) + "\n")
            with patch.object(forwarder, "_post_event") as post_event:
                self.assertEqual(forwarder.poll_once(), 1)
                post_event.assert_called_once_with(event)
                self.assertEqual(forwarder.poll_once(), 0)
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state["offset"], eve_path.stat().st_size)
            self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

    def test_does_not_send_partial_eve_records_until_newline(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            eve_path = Path(temp_dir) / "eve.json"
            state_path = Path(temp_dir) / "cursor.json"
            eve_path.write_text("", encoding="utf-8")
            forwarder = EveForwarder(
                eve_path,
                "https://collector.example.test/api/ingest/suricata",
                "test-ingest-token",
                state_path,
            )
            self.assertEqual(forwarder.poll_once(), 0)
            event = json.dumps({"event_type": "alert", "alert": {"signature": "test"}})
            eve_path.write_text(event, encoding="utf-8")
            with patch.object(forwarder, "_post_event") as post_event:
                self.assertEqual(forwarder.poll_once(), 0)
                post_event.assert_not_called()
                eve_path.write_text(event + "\n", encoding="utf-8")
                self.assertEqual(forwarder.poll_once(), 1)
                post_event.assert_called_once()

    def test_rejects_non_https_ingest_url(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                EveForwarder(
                    Path(temp_dir) / "eve.json",
                    "http://collector.example.test/api/ingest/suricata",
                    "test-ingest-token",
                    Path(temp_dir) / "cursor.json",
                )


if __name__ == "__main__":
    unittest.main()
