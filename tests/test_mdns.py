# SPDX-License-Identifier: Apache-2.0
"""Synthetic DNS-SD replies only. No packets leave the test process."""

import socket
import struct
import sys
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import MagicMock, call, patch

import lab
from lab_mdns import _interfaces, _records, check_http_service

PEER = ("192.0.2.1", 5353)
QUESTION = b"\x05_http\x04_tcp\x05local\x00\x00\x0c\x00\x01"
QUERY = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + QUESTION
PTR = b"\xc0\x0c"  # Points at the name in QUESTION.
WIFI = "192.168.4.7"


def record(owner, kind, data, ttl=10):
    return owner + struct.pack("!HHIH", kind, 1, ttl, len(data)) + data


def response(ip=PEER[0], port=80, txt=b"\x09brand=GHL\x0bname=SECRET"):
    header = struct.pack("!6H", 0, 0x8400, 1, 1, 0, 2 + (txt is not None))
    instance = b"\x0bGHL-PRIVATE" + PTR
    host = b"\x0dProfiLux-HOME\x05local\x00"
    # Compress the service owner by pointing to the PTR answer's instance.
    owner = struct.pack("!H", 0xc000 + len(header + QUESTION + PTR) + 10)
    return (header + QUESTION + record(PTR, 12, instance)
            + record(owner, 33, struct.pack("!3H", 0, 0, port) + host)
            + (record(owner, 16, txt) if txt is not None else b"")
            + record(host, 1, socket.inet_aton(ip)))


class DiscoveryTests(unittest.TestCase):
    def browse(self, *responses, busy=False, known=(), direct=False, identify=False, expected=()):
        argv = ["lab.py", "discover"]
        if known:
            argv.extend(["--known", *known])
        if direct:
            argv.append("--direct")
        if identify:
            argv.append("--identify")
        now = 0.0
        sent = []
        packets = iter(responses)

        def receive(size):
            nonlocal now
            packet = next(packets, None)
            if packet is None:
                now += sock.settimeout.call_args.args[0]
                raise socket.timeout("PRIVATE")
            now += 0.05
            return packet

        with patch.object(sys, "argv", argv), patch("lab_mdns.time.monotonic", lambda: now), \
                patch("lab_mdns.socket.socket") as udp, \
                patch("lab.identify_ghl") as check, \
                patch("lab.socket.create_connection") as tcp, redirect_stdout(StringIO()) as report:
            sock = udp.return_value.__enter__.return_value
            sock.getsockname.return_value = (WIFI, 12345)
            check.side_effect = lambda ip: "compatible" if now == 15 else self.fail("early GET")
            if busy:
                sock.bind.side_effect = [OSError("PRIVATE"), None]
            sock.recvfrom.side_effect = receive
            sock.sendto.side_effect = lambda query, dest: sent.append((now, query, dest))
            lab.main()
            tcp.assert_not_called()
            self.assertEqual([str(c.args[0]) for c in check.call_args_list], list(expected))
            routes = list(known) or (["192.0.2.1"] if sys.platform == "win32" else [])
            self.assertEqual(udp.call_count, len(routes) + 1 + (len(known) if direct else 0))
            udp.assert_called_with(socket.AF_INET, socket.SOCK_DGRAM)
            self.assertEqual(sock.connect.call_args_list, [call((ip, 5353)) for ip in routes])
            self.assertEqual(sent[:4], [(t, QUERY, ("224.0.0.251", 5353)) for t in (0, 1, 3, 7)])
            if direct:
                self.assertEqual([s[1:] for s in sent[4:]], [(QUERY, (ip, 5353)) for ip in known])
                self.assertEqual(sent[4][0], 15)
            else:
                self.assertEqual(len(sent), 4)
                self.assertEqual(now, 15)
            local = socket.inet_aton(WIFI) if routes else bytes(4)
            sock.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, local)
            if not busy:
                sock.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                                socket.inet_aton("224.0.0.251") + local)
        return report.getvalue()

    @patch("lab_mdns.sys.platform", "win32")
    def test_windows_pins_membership_and_outbound_adapter_even_without_known_ips(self):
        self.browse()
        self.browse(busy=True)
        self.browse(known=["192.168.4.42", "192.168.4.43"])
        with patch("lab_mdns._route_ip", side_effect=OSError):
            self.assertEqual(_interfaces([]), [bytes(4)])

    def test_one_adapter_per_distinct_route(self):
        lan, wifi = socket.inet_aton("10.1.1.5"), socket.inet_aton(WIFI)
        peers = [socket.inet_aton(f"192.168.4.{i}") for i in range(1, 5)]
        with patch("lab_mdns._route_ip", side_effect=[OSError, wifi, lan, wifi]):
            self.assertEqual(_interfaces(peers), [lan, wifi])

    @patch("lab_mdns.sys.platform", "win32")
    def test_blind_identification_checks_two_renamed_units_before_revealing_addresses(self):
        a, b, other, txt = [f"192.168.4.{i}" for i in range(21, 25)]
        packets = []
        for ip in (a, other, txt, b, a):
            packet = response(ip) if ip == txt else response(ip, txt={a: b"", b: b"\0"}.get(ip))
            if ip in (a, b):
                packet = packet.replace(b"GHL-PRIVATE", b"KitchenTank").replace(
                    b"ProfiLux-HOME", b"MyHomeDisplay")
            packets.append((0.1, socket.inet_aton(ip), _records(packet)))

        def open_ws(address, port):
            self.assertEqual(local.getvalue(), "")
            self.assertEqual(port, 80)
            ws = MagicMock()
            ws.__enter__.return_value.recv.side_effect = (
                ["unrelated"] if str(address) == other else
                ["greetings client #2", "server->count() #1", TimeoutError, "ACK <0>", TimeoutError])
            return ws

        for show in (False, True):
            argv = ["lab.py", "discover", "--identify"]
            if show:
                argv.append("--show-addresses")
            with patch.object(sys, "argv", argv), patch("lab_mdns.socket.socket"), \
                    patch("lab_mdns._route_ip", return_value=socket.inet_aton(WIFI)) as route, \
                    patch("lab_mdns._browse_packets", return_value=packets), \
                    patch("lab.ghl_websocket", side_effect=open_ws) as ws, \
                    redirect_stdout(StringIO()) as report, redirect_stderr(StringIO()) as local:
                lab.main()
            route.assert_called_once_with("192.0.2.1")
            self.assertEqual([str(c.args[0]) for c in ws.call_args_list], [a, other, b])
            self.assertEqual(report.getvalue().count("ProfiLux-compatible"), 2)
            self.assertIn("| 2 | text | text | 80 | empty | yes |", report.getvalue())
            self.assertIn("Device 2 (GHL-text): inconclusive", report.getvalue())
            for ip in (a, b, other, txt):
                self.assertNotIn(ip, report.getvalue())
            if show:
                self.assertEqual(report.getvalue(), blind)
                self.assertIn(f"Device 1 (text): {a}", local.getvalue())
                self.assertIn(f"Device 4 (text): {b}", local.getvalue())
                self.assertNotIn(txt, local.getvalue())
            else:
                blind = report.getvalue()
                self.assertEqual(local.getvalue(), "")

    def test_identify_checks_both_names_once_after_browse_in_known_order(self):
        a, b, other = "192.168.4.42", "192.168.4.43", "192.168.4.44"
        first = (response(a, txt=None), (a, 5353))
        plain = response(b, txt=None).replace(b"GHL-PRIVATE", b"KitchenTank").replace(
            b"ProfiLux-HOME", b"MyHomeDisplay")
        packets = ((plain, (b, 5353)), first, first, (response(other, txt=None), (other, 5353)))
        self.browse(*packets)
        public = self.browse(*packets, identify=True, expected=[b, a, other])
        self.assertNotIn("kitchen", public.lower())
        self.assertNotIn("display", public.lower())
        report = self.browse(*packets, known=[a, b], identify=True, expected=[a, b])
        self.assertIn("HTTP services observed: 3", report)
        self.assertIn("GHL 1: compatible", report)
        self.assertIn("GHL 2: compatible", report)
        for ip in (a, b, other, WIFI):
            self.assertNotIn(ip, report)

    def test_identify_skips_nonempty_or_malformed_txt_even_in_a_late_packet(self):
        ip = "192.168.4.42"
        peer = (ip, 5353)
        header = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0)
        for txt in (b"\x09brand=GHL", b"\x07other=1", b"\xff", b"\0\0"):
            late = header + record(b"\x0bGHL-PRIVATE" + QUESTION[:-4], 16, txt)
            report = self.browse((response(ip, txt=b"\0"), peer), None, None, None,
                                 (late, peer), identify=True)
            self.assertIn("HTTP TXT data present", report)

    def test_empty_txt_cannot_erase_data_in_the_same_or_a_later_packet(self):
        ip = "192.168.4.42"
        peer = (ip, 5353)
        packet = response(ip)
        for empty in (b"", b"\0"):
            extra = record(b"\x0bGHL-PRIVATE" + PTR, 16, empty)
            mixed = packet[:11] + b"\x04" + packet[12:] + extra
            for packets in ([(mixed, peer)], [(packet, peer), (response(ip, txt=empty), peer)]):
                report = self.browse(*packets, identify=True)
                self.assertIn("HTTP TXT data present", report)
                self.assertIn("| 80 | GHL | yes |", report)

    def test_identify_requires_matching_private_sender_port_and_ptr(self):
        a, b = "192.168.4.42", "192.168.4.43"
        self.browse((response(a, txt=None), (b, 5353)), (response(a, 443, None), (a, 5353)),
                    (response(txt=None), PEER), identify=True)
        self.browse((response(b, txt=None), (b, 5353)), known=[a], identify=True)
        report = self.browse((response(a, txt=None), (a, 5353)), (response(b), (b, 5353)),
                             identify=True, expected=[a])
        self.assertNotIn("PRIVATE", report)
        self.assertNotIn(a, report)

    def test_too_many_candidates_require_an_explicit_subset(self):
        ips = [f"10.1.1.{i}" for i in range(1, 10)]
        packets = [(response(ip, txt=None), (ip, 5353)) for ip in ips]
        self.assertIn("Limit the check", self.browse(*packets, identify=True))

    def test_matches_sender_and_advertised_ip_separately_across_quiet_intervals(self):
        known = ["192.168.4.42", "192.168.4.43", "192.168.4.44"]
        packet = response()[:-4] + socket.inet_aton(known[1])
        peer = (known[0], 5353)
        report = self.browse(None, (packet, peer), None, None, (packet, peer),
                             (response(), PEER), known=known)
        self.assertIn("HTTP services observed: 2", report)
        self.assertIn("| GHL 1 | GHL 2 |", report)
        self.assertIn("GHL 3: no matching HTTP service observed", report)
        self.assertIn("PTR replies: 2; times (s): 1.05, 7.05", report)
        self.assertIn("Instance: 'GHL-PRIVATE'; PTR TTL: 10s", report)
        self.assertIn("Host: 'ProfiLux-HOME.local'; port: 80", report)
        self.assertIn("brand=GHL", report)
        self.assertIn("'name' (6 bytes)", report)
        for private in (*known, PEER[0], "SECRET"):
            self.assertNotIn(private, report)

    def test_known_sender_does_not_require_an_a_record_and_addresses_in_names_are_hidden(self):
        known = "192.168.1.42"
        label = known.encode()
        header = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0)
        packet = header + record(QUESTION[:-4], 12, bytes([len(label)]) + label + PTR)
        report = self.browse((packet, (known, 5353)), known=[known])
        self.assertIn("| GHL 1 | - |", report)
        self.assertIn("Instance: '[IP]'", report)
        self.assertNotIn(known, report)

    def test_known_ip_is_a_comparison_not_a_filter(self):
        report = self.browse((response(), PEER), known=["10.1.2.3"])
        self.assertIn("HTTP services observed: 1", report)
        self.assertIn("GHL 1: no matching HTTP service observed", report)
        self.assertNotIn("PRIVATE", report)
        self.assertNotIn("10.1.2.3", report)

    def test_optional_direct_answers_never_count_as_multicast(self):
        known = ["192.168.4.42", "192.168.4.43"]
        packet = response()[:-4] + socket.inet_aton(known[0])
        report = self.browse(None, None, None, None, (response(), PEER), (packet, (known[0], 5353)),
                             known=known, direct=True)
        multicast, direct = report.split("### Direct mDNS")
        self.assertIn("HTTP services observed: 0", multicast)
        self.assertIn("GHL 1: no matching HTTP service observed", multicast)
        self.assertIn("GHL 1:\n  Instance: 'GHL-PRIVATE'", direct)
        self.assertIn("GHL 2:\nno reply observed", direct)
        self.assertNotIn("192.168.", report)

    def test_invalid_known_input_does_not_send_or_echo(self):
        for args in (["192.168.1.5:80"], ["192.168.1.5", "192.168.1.5"]):
            with patch.object(sys, "argv", ["lab.py", "discover", "--known", *args]), \
                    patch("lab_mdns.socket.socket") as udp, redirect_stderr(StringIO()) as err, \
                    self.assertRaises((ValueError, SystemExit)) as stopped:
                lab.main()
            udp.assert_not_called()
            self.assertNotIn("192.168.1.5", err.getvalue() + str(stopped.exception))

    def test_no_ip_discovery_groups_two_controllers_and_keeps_unknown_services(self):
        # One sender advertises two services; its retransmission must not double the count.
        packet = response()
        mixed = packet[:7] + b"\x02" + packet[8:]
        end = len(QUERY) + 12 + len(b"\x0bGHL-PRIVATE" + PTR)
        mixed = mixed[:end] + record(PTR, 12, b"\x09ALICE-123" + PTR) + mixed[end:]
        other = packet.replace(b"PRIVATE", b"ANOTHER").replace(b"HOME", b"WORK")
        other = other[:-1] + b"\x02"
        report = self.browse((QUERY, PEER), (mixed, PEER), (mixed, PEER),
                             (other, ("192.0.2.2", 5353)), (packet, ("192.0.2.3", 9999)))
        self.assertIn("HTTP services observed: 3", report)
        self.assertIn("| 2 | GHL-text | ProfiLux-text | 80 | GHL | yes |", report)
        self.assertIn("| 1 | text-# | - | - | none | - |", report)
        for private in ("192.0.", "alice", "123", "private", "home", "another", "work", "secret"):
            self.assertNotIn(private, report.lower())

    def test_no_ip_browse_falls_back_when_port_is_busy_and_never_assumes_absence(self):
        report = self.browse((b"PRIVATE", PEER), busy=True)
        self.assertIn("One-shot", report)
        self.assertIn("inconclusive", report)
        self.assertNotIn("PRIVATE", report)

    def test_split_records_only_complete_the_matching_senders_service(self):
        header = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0)
        instance = b"\x07PRIVATE" + QUESTION[:-4]
        ptr = header + record(QUESTION[:-4], 12, instance)
        srv = header + record(instance, 33, struct.pack("!3H", 0, 0, 80) + b"\x06GHL123\x05local\x00")
        report = self.browse((ptr, PEER), (ptr, ("192.0.2.3", 5353)), (srv, PEER))
        self.assertIn("| 1 | text | GHL# | 80 | none | - |", report)
        self.assertIn("| 1 | text | - | - | none | - |", report)

    def ask(self, *responses, multicast=False):
        with patch("lab_mdns.socket.socket") as udp:
            sock = udp.return_value.__enter__.return_value
            sock.getsockname.return_value = ("192.0.2.5", 12345)
            sock.recvfrom.side_effect = [*responses, socket.timeout("PRIVATE")]
            result = check_http_service(PEER[0], time.monotonic() + 5, multicast=multicast)
            sock.sendto.assert_called_once_with(QUERY, ("224.0.0.251", 5353) if multicast else PEER)
            if multicast:
                sock.bind.assert_called_once_with(("192.0.2.5", 0))
                sock.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            return result

    def test_multicast_filters_other_responders_and_redacts_device_data(self):
        packet = response()
        others = [(packet, ("192.0.2.7", 5353)), (packet, (PEER[0], 1234))]
        self.assertEqual(self.ask(*others, multicast=True), "no reply observed")
        result = self.ask(*others, (packet, PEER), multicast=True)
        self.assertEqual(result, "PTR reply observed; instance prefix: GHL; host prefix: ProfiLux; "
                                 "HTTP port: 80; IPv4: matched; TXT: GHL")

    def test_direct_reply_with_and_without_echoed_question(self):
        for question in (QUESTION, b""):
            header = struct.pack("!6H", 0, 0x8400, bool(question), 1, 0, 0)
            owner = PTR if question else QUESTION[:-4]
            packet = header + question + record(owner, 12, b"\x07PRIVATE" + PTR)
            self.assertEqual(self.ask((packet, PEER)), "PTR reply observed; instance prefix: other; "
                                                       "SRV: not included; TXT: none")

    def test_ignores_unrelated_metadata_and_checks_advertised_address(self):
        packet = response().replace(b"\x0bGHL-PRIVATE", b"\x0bANY-PRIVATE")
        packet = packet.replace(b"\x09brand=GHL", b"\x09highlight")
        self.assertIn("IPv4: different", self.ask((packet[:-1] + b"\x02", PEER)))
        other = record(b"\x03GHL" + PTR, 16, b"\x09brand=GHL")
        packet = packet[:11] + b"\x04" + packet[12:] + other
        self.assertIn("TXT: no brand marker", self.ask((packet, PEER)))

    def test_rejects_bad_packets_and_accepts_a_later_valid_reply(self):
        expired = response().replace(struct.pack("!I", 10), bytes(4))
        loop = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + PTR
        for packet in (b"PRIVATE", response()[:-1], response().replace(b"http", b"test"),
                       expired, loop, QUERY):
            self.assertEqual(self.ask((packet, PEER)), "no matching reply")
        self.assertIn("PTR reply observed", self.ask((loop, PEER), (response(), PEER)))
