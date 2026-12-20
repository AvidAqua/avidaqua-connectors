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
from unittest.mock import patch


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
            connections = [[step] for step in script] if "--report" in args else [script]
            for steps in connections:
                with listener.accept()[0] as conn, conn.makefile("rb") as requests:
                    conn.settimeout(3)
                    for expected, first, *rest in steps:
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

    def test_report_reads_sparse_channels_and_hides_private_fields(self):
        replies = {
            PROBE: b"ACK <25.000>",
            b"GET SENSOR[0] ACTVALUE[0]\n": b"ACK <25.000>\r\n",
            b"GET SENSOR[0] ACTVALUE[1]\n": b"ACK <77.000>\n",
            b"GET SENSOR[0] DESVALUE\n": b"ACK <24.500>",
            b"GET SENSOR[0] DESCRIPTION\n": b'ACK <"Private name | @owner">',
            b"GET SENSOR[3] ACTVALUE\n": b"ACK <0.000>",
            b"GET SENSOR[3] DESVALUE\n": b"ACK <52.000>",
            b"GET SENSOR[8] ACTVALUE\n": b'ACK <"Private label | @owner">\n',
            b"GET SENSOR[31] ACTVALUE\n": b"ACK <8.12>\n",
            b"GET SENSOR[31] DESCRIPTION\n": b'ACK <"">\n',
            b"GET SYSTEM FIRMWARE\n": b'ACK <"7.52">\n',
            b"GET SYSTEM SERIALNUMBER\n": b'ACK <"PRIVATE-SERIAL">\n',
        }
        requests = [PROBE, b"GET SYSTEM SERIALNUMBER\n", b"GET SYSTEM SERIALNUMBER\n",
                    b"GET SYSTEM FIRMWARE\n"]
        requests += [f"GET SENSOR[{i}] ACTVALUE\n".encode() for i in range(1, 32)]
        requests += [f"GET SENSOR[{i}] ACTVALUE[{j}]\n".encode()
                     for i in (0, 3, 31) for j in range(3)]
        requests += [f"GET SENSOR[{i}] {field}\n".encode()
                     for i in (0, 3, 31) for field in ("DESVALUE", "DESCRIPTION")]
        script = [(request, replies.get(request, b"NACK (-104)\n")) for request in requests]
        report = self.exchange(["probe", "--report"], script)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertEqual(report.stderr, "")
        self.assertIn("Controller firmware: 7.52", report.stdout)
        self.assertIn("Serial read: text (hidden); matched on reconnect", report.stdout)
        self.assertIn("CRLF, LF, no newline", report.stdout)
        self.assertIn("| 0 | 25.000 | 25.000 | 77.000 | NACK (-104) | 24.500 | set | ? |",
                      report.stdout)
        self.assertIn("| 3 | 0.000 | NACK (-104) | NACK (-104) | NACK (-104) | 52.000 | NACK (-104) | ? |",
                      report.stdout)
        self.assertIn("| 31 | 8.12 |", report.stdout)
        self.assertIn("NACK (-104) | empty | ? |", report.stdout)
        for private in (HOST, "PRIVATE-SERIAL", "Private label", "Private name", "@owner", "ACK <"):
            self.assertNotIn(private, report.stdout)

    def test_report_finds_indexed_only_slot_without_serial_support(self):
        missing = b"NACK (-104)\n"
        script = [(PROBE, missing), (b"GET SYSTEM SERIALNUMBER\n", missing),
                  (b"GET SYSTEM FIRMWARE\n", missing)]
        script += [(f"GET SENSOR[{i}] ACTVALUE\n".encode(), missing) for i in range(1, 32)]
        for i in range(32):
            script.append((f"GET SENSOR[{i}] ACTVALUE[0]\n".encode(),
                           b"ACK <24.8>\n" if i == 7 else missing))
            if i == 7:
                script.extend([(b"GET SENSOR[7] ACTVALUE[1]\n", missing),
                               (b"GET SENSOR[7] ACTVALUE[2]\n", missing)])
        script.extend([(b"GET SENSOR[7] DESVALUE\n", missing),
                       (b"GET SENSOR[7] DESCRIPTION\n", missing)])
        report = self.exchange(["probe", "--report", "--discover"], script)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertNotIn("Multicast", report.stdout)  # Loopback never browses the network.
        self.assertIn("Serial read: NACK (-104)", report.stdout)
        self.assertIn("NACK (-104) on 31 other sensor slots", report.stdout)
        self.assertIn("| 7 | NACK (-104) | 24.8 |", report.stdout)

    def test_report_does_not_confirm_a_changed_serial(self):
        result = self.exchange(["probe", "--report"], [
            (PROBE, b"ACK <8.3>\n"),
            (b"GET SYSTEM SERIALNUMBER\n", b"ACK <123456>\n"),
            (b"GET SYSTEM SERIALNUMBER\n", b"ACK <654321>\n"),
        ])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not confirm the same serial on reconnect", result.stdout)
        for value in ("123456", "654321"):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_discovery_requires_report_and_never_contacts_a_denied_target_again(self):
        result = cli("probe", HOST, "--discover")
        self.assertIn("--discover requires --report", result.stderr)
        result = self.exchange(["probe", "--report", "--discover"], [(PROBE, b"NACK (-105)")])
        self.assertIn("NACK (-105)", result.stdout)
        self.assertNotIn("Multicast", result.stdout)

    def test_report_only_browses_on_explicit_request(self):
        import lab
        from contextlib import redirect_stdout
        from io import StringIO
        from ipaddress import IPv4Address

        for discover in (False, True):
            replies = [("ACK <0.0>", "LF"), ("NACK (-101)", "LF"), ("NACK (-105)", "LF")]
            with patch("lab.socket.create_connection"), patch("lab.read_field", side_effect=replies), \
                    patch("lab.check_http_service", return_value="checked") as check, \
                    redirect_stdout(StringIO()) as report, self.assertRaises(SystemExit):
                lab.probe_report(IPv4Address("192.0.2.1"), 10002, discover=discover)
            self.assertEqual([c.kwargs.get("multicast", False) for c in check.call_args_list],
                             [True, False] if discover else [False])
            self.assertEqual("Multicast question" in report.getvalue(), discover)
            self.assertNotIn("192.0.2.1", report.getvalue())

    def test_report_never_echoes_unexpected_or_partial_replies(self):
        for reply in (b'ACK <"PRIVATE', b"ACK <PRIVATE>\ntrailing", b"ACK <\x81PRIVATE>\n"):
            result = self.exchange(["probe", "--report"], [(PROBE, reply)])
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Partial report", result.stdout)
            self.assertNotIn("PRIVATE", result.stdout + result.stderr)
            self.assertNotIn(HOST, result.stdout + result.stderr)

    def test_report_stops_on_access_denied(self):
        result = self.exchange(["probe", "--report"], [(PROBE, b"NACK (-105)")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NACK (-105)", result.stdout)
        self.assertIn("read-only", result.stdout)

    def test_report_redacts_numeric_ids_and_unrecognized_firmware(self):
        import lab
        self.assertEqual(lab.report_field(lambda _: "ACK <123456>", lab.GHL_SERIAL),
                         "numeric (hidden); matched on reconnect")
        for request, reply in ((lab.GHL_SERIAL, 'ACK <"SN-\ufffd">'),
                               ("GET SYSTEM FIRMWARE", 'ACK <"7.52 PRIVATE">')):
            self.assertEqual(lab.report_field(lambda _: reply, request), "unrecognized (hidden)")
        result = cli("probe", "--report", HOST + ":10002")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(HOST, result.stdout + result.stderr)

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
