#!/usr/bin/env python3
"""Forward new Suricata EVE flow and detection records to Sentinel Zero."""

import argparse
import json
import logging
import os
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


LOGGER = logging.getLogger("ztna.forwarder")
DEFAULT_INGEST_URL = (
    "https://zero-trust-network-enterprise-and.onrender.com/api/ingest/suricata"
)
MAX_EVENT_BYTES = 1_048_576
FORWARDED_TYPES = {"alert", "anomaly", "flow"}


class RetryableIngestError(Exception):
    pass


class PermanentIngestError(Exception):
    pass


class EveForwarder:
    def __init__(
        self,
        eve_path,
        ingest_url,
        token,
        state_path,
        poll_seconds=1.0,
        timeout_seconds=10.0,
    ):
        parsed_url = urlsplit(ingest_url)
        if parsed_url.scheme != "https" or not parsed_url.netloc:
            raise ValueError("ingest URL must use HTTPS")
        if not token or not token.isascii() or any(char.isspace() for char in token):
            raise ValueError("ZTN_INGEST_TOKEN must be set to a non-whitespace token")
        if not 0.1 <= poll_seconds <= 60:
            raise ValueError("poll interval must be between 0.1 and 60 seconds")
        self.eve_path = Path(eve_path).expanduser()
        self.ingest_url = ingest_url
        self.token = token
        self.state_path = Path(state_path).expanduser()
        self.poll_seconds = poll_seconds
        self.timeout_seconds = timeout_seconds
        self.state = self._load_state()

    def _load_state(self):
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read forwarder cursor: {exc}") from exc
        if (
            not isinstance(state, dict)
            or not all(isinstance(state.get(key), int) for key in ("device", "inode", "offset"))
            or state["offset"] < 0
        ):
            raise ValueError("forwarder cursor file is invalid")
        return state

    def _save_state(self, device, inode, offset):
        self.state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary_path = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
        temporary_path.write_text(
            json.dumps({"device": device, "inode": inode, "offset": offset}),
            encoding="utf-8",
        )
        temporary_path.chmod(0o600)
        os.replace(temporary_path, self.state_path)
        self.state = {"device": device, "inode": inode, "offset": offset}

    def _post_event(self, event):
        payload = json.dumps(
            event, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("utf-8")
        if len(payload) > MAX_EVENT_BYTES:
            raise PermanentIngestError("EVE event exceeds the API 1 MiB request limit")
        request = Request(
            self.ingest_url,
            data=payload,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                status = response.status
                response.read()
        except HTTPError as exc:
            if exc.code == 429 or exc.code >= 500:
                raise RetryableIngestError(
                    f"ingest service returned HTTP {exc.code}"
                ) from exc
            raise PermanentIngestError(
                f"ingest service rejected the event with HTTP {exc.code}"
            ) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise RetryableIngestError(
                f"could not reach ingest service: {exc}"
            ) from exc
        if status not in (200, 201):
            raise RetryableIngestError(
                f"ingest service returned unexpected HTTP {status}"
            )

    def poll_once(self):
        file_stat = self.eve_path.stat()
        device, inode, size = file_stat.st_dev, file_stat.st_ino, file_stat.st_size
        if self.state is None:
            offset = size
        elif (
            self.state["device"] != device
            or self.state["inode"] != inode
            or size < self.state["offset"]
        ):
            offset = 0
        else:
            offset = self.state["offset"]
        if self.state is None or (
            self.state["device"] != device
            or self.state["inode"] != inode
            or size < self.state["offset"]
        ):
            self._save_state(device, inode, offset)

        forwarded = 0
        with self.eve_path.open("rb") as eve_file:
            eve_file.seek(offset)
            while True:
                line_start = eve_file.tell()
                line = eve_file.readline(MAX_EVENT_BYTES + 1)
                if not line or not line.endswith(b"\n"):
                    break
                if len(line) > MAX_EVENT_BYTES:
                    raise PermanentIngestError(
                        f"EVE event at byte {line_start} exceeds the 1 MiB limit"
                    )
                try:
                    event = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise PermanentIngestError(
                        f"invalid EVE JSON at byte {line_start}"
                    ) from exc
                if not isinstance(event, dict) or not isinstance(
                    event.get("event_type"), str
                ):
                    raise PermanentIngestError(
                        f"EVE record at byte {line_start} has no event_type"
                    )
                if event["event_type"] in FORWARDED_TYPES:
                    self._post_event(event)
                    forwarded += 1
                    LOGGER.info("forwarded Suricata %s event", event["event_type"])
                self._save_state(device, inode, eve_file.tell())
        return forwarded

    def run(self):
        retry_seconds = 1
        while True:
            try:
                forwarded = self.poll_once()
                if forwarded:
                    LOGGER.info("forwarded %d new Suricata event(s)", forwarded)
                retry_seconds = 1
                time.sleep(self.poll_seconds)
            except RetryableIngestError as exc:
                LOGGER.warning("%s; retrying in %d seconds", exc, retry_seconds)
                time.sleep(retry_seconds)
                retry_seconds = min(retry_seconds * 2, 60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        default=os.environ.get("ZTN_SURICATA_EVE_PATH", "/var/log/suricata/eve.json"),
        help="Suricata EVE JSON log path",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("ZTN_INGEST_URL", DEFAULT_INGEST_URL),
        help="Sentinel Zero HTTPS ingestion URL",
    )
    parser.add_argument(
        "--state",
        default=os.environ.get(
            "ZTN_FORWARDER_STATE",
            str(Path.home() / ".local" / "state" / "ztna-suricata" / "cursor.json"),
        ),
        help="private local cursor file",
    )
    parser.add_argument(
        "--poll-seconds",
        type=float,
        default=float(os.environ.get("ZTN_FORWARDER_POLL_SECONDS", "1")),
        help="log polling interval",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        EveForwarder(
            args.file,
            args.url,
            os.environ.get("ZTN_INGEST_TOKEN", ""),
            args.state,
            args.poll_seconds,
        ).run()
    except (OSError, ValueError, PermanentIngestError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
