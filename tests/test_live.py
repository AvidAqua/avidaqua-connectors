# SPDX-License-Identifier: Apache-2.0
"""Exercise the CLI against a scripted controller on the loopback interface."""

import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


HOST = "127.0.0.1"
PROBE = b"GET SENSOR[0] ACTVALUE\n"
EXAMPLE = [
    (b"GET SERIAL\n", b"DEMO-1\n"),
    (b"GET TEMP\n", b"25.1\r\n"),
    (b"GET PH\n", b"8.2\n"),
]


def cli(*args):
    return subprocess.run(
        [sys.executable, "lab.py", *args], capture_output=True, text=True, timeout=5
    )


class LiveTests(unittest.TestCase):
    def exchange(self, args, script, record=None, *, keep_open=False):
        with ThreadPoolExecutor(max_workers=1) as pool, socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen()
            listener.settimeout(3)
            port = str(listener.getsockname()[1])
            command = [*args, HOST, "--port", port]
            if record is not None:
                command.extend(["--record", record])
            result = pool.submit(cli, *command)
            with listener.accept()[0] as conn, conn.makefile("rb") as requests:
                conn.settimeout(3)
                for expected, first, *rest in script:
                    self.assertEqual(requests.readline(512), expected)
                    conn.sendall(first)
                    for part in rest:
                        time.sleep(0.01)
                        conn.sendall(part)
                if not keep_open:
                    conn.shutdown(socket.SHUT_WR)
                self.assertEqual(requests.read(1), b"", "unexpected extra command")
            return result.result()

    def test_probe_split_reply(self):
        result = self.exchange(["probe"], [(PROBE, b"ACK <24.", b"412>\r", b"\n")])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Connected (CRLF).", result.stdout)
        self.assertIn("24.412", result.stdout)
        self.assertIn("type and unit unknown", result.stdout)

    def test_probe_accepts_unterminated_ghl_reply_on_open_socket(self):
        result = self.exchange(["probe"], [(PROBE, b"ACK <24.", b"412>")], keep_open=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Connected (no newline).", result.stdout)
        self.assertIn("Sensor 0: 24.412", result.stdout)

    def test_probe_consumes_delayed_crlf_after_complete_frame(self):
        result = self.exchange(["probe"], [(PROBE, b"ACK <24.412>", b"\r\n")], keep_open=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Connected (CRLF).", result.stdout)

    def test_probe_an_active_channel_without_scanning(self):
        result = self.exchange(["probe", "--sensor", "3"],
                               [(b"GET SENSOR[3] ACTVALUE\n", b"ACK <8.2>\n")])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Connected (LF).", result.stdout)
        self.assertIn("Sensor 3: 8.2", result.stdout)

    def test_probe_surfaces_nack_codes(self):
        disabled = self.exchange(["probe"], [(PROBE, b"NACK (-105)")], keep_open=True)
        self.assertNotEqual(disabled.returncode, 0)
        self.assertIn("NACK (-105)", disabled.stderr)
        self.assertIn("read-only", disabled.stderr)

        missing = self.exchange(["probe"], [(PROBE, b"NACK (-104)")], keep_open=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("NACK (-104)", missing.stderr)
        self.assertIn("--sensor", missing.stderr)

    def test_probe_rejects_bad_replies(self):
        for reply in (
            b"NACK <24.412>\r\n",
            b"ACK <24.412",
            b"ACK <24.412>\r",
            b"ACK <" + b"0" * 512 + b"24.412>\r\n",
            b"ACK <24.412> junk\r\n",
            b"ACK <24.412>\nACK <0>\n",
            b"ACK <2\x815>\r\n",
        ):
            with self.subTest(reply=reply):
                result = self.exchange(["probe"], [(PROBE, reply)])
                self.assertNotEqual(result.returncode, 0)

    def test_decode_reply_handles_cp1252_descriptions_and_rejects_corrupt_numbers(self):
        import lab
        self.assertEqual(lab.decode_reply('ACK <"Süßwasser">'.encode("cp1252")), 'ACK <"Süßwasser">')
        self.assertEqual(lab.decode_reply(b'ACK <"Bad\x81name">'), 'ACK <"Bad\ufffdname">')
        with self.assertRaises(ValueError):
            lab.decode_reply(b"ACK <2\x815>")

    def test_read_reply_reports_partial_bytes_on_timeout_and_preserves_stream(self):
        import lab
        client, server = socket.socketpair()
        with client, server:
            server.sendall(b"ACK <24.")
            with self.assertRaisesRegex(ValueError, r"received 8 bytes.*ACK <24\."):
                lab.read_reply(client, time.monotonic() + 0.05)

        client, server = socket.socketpair()
        with client, server:
            server.sendall(b'ACK <"SN-1">')
            body1, framing1 = lab.read_reply(client, time.monotonic() + 2)
            self.assertEqual((body1, framing1), (b'ACK <"SN-1">', "no newline"))
            server.sendall(b"ACK <24.412>")
            body2, framing2 = lab.read_reply(client, time.monotonic() + 2)
            self.assertEqual((body2, framing2), (b"ACK <24.412>", "no newline"))

    def test_record_and_replay_without_controller(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.json"
            live = self.exchange(["live", "example"], EXAMPLE, record=path)
            self.assertEqual(live.returncode, 0, live.stderr)
            replay = cli("replay", "example", path)
            self.assertEqual(replay.returncode, 0, replay.stderr)
            for value in ("25.1", "8.2"):
                self.assertIn(value, live.stdout)
                self.assertIn(value, replay.stdout)

    def test_incomplete_poll_publishes_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.json"
            script = EXAMPLE[:2] + [(b"GET PH\n", b"8.")]
            result = self.exchange(["live", "example"], script, record=path)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("25.1", result.stdout)
            self.assertFalse(path.exists())

    def test_live_reports_rejection_reason_and_verbose_trace(self):
        script = [
            (b"GET SERIAL\n", b"DEMO-1\n"),
            (b"GET TEMP\n", b"78.0\n"),
        ]
        result = self.exchange(["live", "-v", "example"], script)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("out of range", result.stderr)
        self.assertIn("last read: GET TEMP", result.stderr)
        self.assertIn("> GET TEMP", result.stderr)
        self.assertIn("< 78.0", result.stderr)

    def test_replay_points_to_the_first_difference(self):
        case = json.loads(Path("connectors/example/cases/online.json").read_text())
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "example.json"
            case["expect"]["readings"][1][3] = 8.3
            path.write_text(json.dumps(case))
            result = cli("replay", "example", path)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("p1: expected 8.3 ph, got 8.2 ph", result.stderr)

            case["exchange"][1][1] = "78.0"
            path.write_text(json.dumps(case))
            result = cli("replay", "example", path)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("stopped before GET PH", result.stderr)
            self.assertIn("out of range", result.stderr)

            case["exchange"][1][1] = "25.1"
            case["exchange"][2][1] = "15.0"
            path.write_text(json.dumps(case))
            result = cli("replay", "example", path)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("connector rejected the poll", result.stderr)
            self.assertIn("out of range", result.stderr)

            case["exchange"][2][1] = "8.2"
            case["exchange"].append(["GET ORP", "300"])
            path.write_text(json.dumps(case))
            result = cli("replay", "example", path)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("stopped before GET ORP", result.stderr)
