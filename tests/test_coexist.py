# SPDX-License-Identifier: Apache-2.0
"""Two real loopback transports, never a controller or a LAN broadcast."""

import socket
import unittest
from unittest.mock import Mock
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO

import lab

try:
    from websockets.sync.server import serve
except ImportError:
    serve = None

HOST = "127.0.0.1"


@unittest.skipUnless(serve, "optional websockets package not installed")
class CoexistenceTests(unittest.TestCase):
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
