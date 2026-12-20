# SPDX-License-Identifier: Apache-2.0
"""Two real loopback transports, never a controller or a LAN broadcast."""

import socket
import unittest
from unittest.mock import Mock, patch
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO

import lab

try:
    from websockets.sync.server import serve
except ImportError:
    serve = None

HOST = "127.0.0.1"
HELLO = ["greetings client #3", "server->count() #1"]
SWITCH = "GET SWITCHCHANNEL[0] ACTSTATE"


class IdentificationTests(unittest.TestCase):
    def identify(self, frames, *, sent=False):
        with patch("lab.ghl_websocket") as session:
            ws = session.return_value.__enter__.return_value
            ws.recv.side_effect = frames
            result = lab.identify_ghl(HOST)
            session.assert_called_once_with(HOST, 80)
            if sent:
                ws.send.assert_called_once_with(SWITCH)
            else:
                ws.send.assert_not_called()
            for private in (HOST, "PRIVATE", "ACK <", "client #"):
                self.assertNotIn(private, result)
            return result

    def test_no_get_on_foreign_busy_or_ambiguous_socket(self):
        for frames in ([TimeoutError], ["PRIVATE"], [b"greetings client #1"], ["ACK <1>"],
                       [HELLO[0], TimeoutError], [HELLO[0], "server->count() #2"],
                       [*HELLO, "ACK <1>"]):
            self.assertIn("inconclusive", self.identify(frames))

    def test_only_binary_switch_states_in_text_replies_match(self):
        for state in ("0", "1", "0.000", "1.0"):
            result = self.identify([*HELLO, TimeoutError, f"ACK <{state}>", TimeoutError], sent=True)
            self.assertIn("ProfiLux-compatible", result)
        for bad in (["NACK (-101)"], [b"ACK <1>"], [TimeoutError], ["ACK <7.52>"],
                    ['ACK <"PRIVATE">'], ["ACK <1>", "ACK <0>"], ["ACK <1>"] * 3,
                    ["ACK <1>", "server->count() #2"]):
            result = self.identify([*HELLO, TimeoutError, *bad, TimeoutError], sent=True)
            self.assertIn("inconclusive", result)

    def test_first_connection_failure_is_local_to_that_candidate(self):
        with patch("lab.ghl_websocket", side_effect=OSError("PRIVATE")):
            result = lab.identify_ghl(HOST)
            self.assertIn("inconclusive at connection", result)
            self.assertNotIn("PRIVATE", result)


@unittest.skipUnless(serve, "optional websockets package not installed")
class CoexistenceTests(unittest.TestCase):
    def test_identification_opens_only_one_websocket_and_sends_only_one_get(self):
        events = []

        def websocket(ws):
            events.append(ws.request.path)
            for line in HELLO:
                ws.send(line)
            events.append(ws.recv(timeout=3))
            ws.send("ACK <1>")
            ws.send("ACK <1>")
            events.extend(ws)

        with ThreadPoolExecutor(max_workers=1) as pool, serve(websocket, HOST, 0) as server, \
                patch("lab.socket.create_connection", wraps=socket.create_connection) as connect:
            pool.submit(server.serve_forever)
            port = server.socket.getsockname()[1]
            result = lab.identify_ghl(HOST, port)
            self.assertIn("ProfiLux-compatible", result)
            connect.assert_called_once_with((HOST, port), timeout=3)
        self.assertEqual(events, ["/ghl-api/", SWITCH])

    def run_probe(self, *, clock='ACK <"1700000000">', firmware=b'ACK <"7.52">', busy=False):
        events = []

        def websocket(ws):
            events.append(ws.request.path)
            ws.send("greetings client #3")
            ws.send("server->count() #1")
            events.append(ws.recv(timeout=3))
            ws.send('ACK <"7.52">')
            ws.send('ACK <"7.52">')
            if not busy:
                events.append(ws.recv(timeout=3))
                ws.send(clock)
            ws.wait_closed(timeout=5)

        def tcp():
            with listener.accept()[0] as conn, conn.makefile("rb") as stream:
                conn.settimeout(5)
                events.append(stream.readline(128))
                if busy:
                    # An occupied controller accepts TCP but never answers the GET.
                    self.assertEqual(stream.read(1), b"")
                    return
                conn.sendall(b"ACK <24.937>")
                if request := stream.readline(128):
                    events.append(request)
                    conn.sendall(firmware)
                    self.assertEqual(stream.read(1), b"")

        with ThreadPoolExecutor(max_workers=2) as pool, socket.socket() as listener, \
                serve(websocket, HOST, 0) as server, redirect_stdout(StringIO()) as report:
            listener.bind((HOST, 0))
            listener.listen()
            listener.settimeout(4)
            pool.submit(server.serve_forever)
            simulated = pool.submit(tcp)
            try:
                lab.probe_coexistence(HOST, listener.getsockname()[1], server.socket.getsockname()[1])
                passed = True
            except SystemExit as exc:
                self.assertEqual(exc.code, 1)
                passed = False
            simulated.result(timeout=5)
        expected = ["/ghl-api/", "GET SYSTEM FIRMWARE", b"GET SENSOR[0] ACTVALUE\n"]
        if not busy:
            expected.append("GET SYSTEM UNIXTIME")
            if clock == 'ACK <"1700000000">':
                expected.append(b"GET SYSTEM FIRMWARE\n")
        self.assertEqual(events, expected)
        for private in (HOST, "PRIVATE", "24.937", "1700000000", "ACK <", "client #"):
            self.assertNotIn(private, report.getvalue())
        return passed, report.getvalue()

    def test_alternating_reads_allow_greetings_and_duplicate_frames(self):
        passed, report = self.run_probe()
        self.assertTrue(passed, report)
        self.assertIn("alternating reads passed", report)

    def test_unrelated_websocket_message_cannot_pass_as_clock(self):
        passed, report = self.run_probe(clock='ACK <"PRIVATE">')
        self.assertFalse(passed)
        self.assertIn("inconclusive at WebSocket clock", report)

    def test_other_websocket_clients_make_replies_ambiguous(self):
        ws = Mock()
        ws.recv.side_effect = ["server->count() #2", 'ACK <"7.52">']
        with self.assertRaisesRegex(lab.ReportStopped, "Cannot isolate"):
            lab.websocket_read(ws, lab.GHL_FIRMWARE, lab.GHL_VERSION)

    def test_different_tcp_firmware_fails_cross_check(self):
        passed, report = self.run_probe(firmware=b'ACK <"7.60">')
        self.assertFalse(passed)
        self.assertIn("inconclusive at TCP firmware", report)

    def test_connected_but_silent_tcp_does_not_pass_or_retry(self):
        passed, report = self.run_probe(busy=True)
        self.assertFalse(passed)
        self.assertIn("inconclusive at TCP sensor read", report)
        self.assertIn("No retry", report)
