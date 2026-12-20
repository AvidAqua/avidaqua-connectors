# SPDX-License-Identifier: Apache-2.0
"""Synthetic DNS-SD replies only. No packets leave the test process."""

import socket
import struct
import sys
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

import lab
from lab_mdns import check_http_service

PEER = ("192.0.2.1", 5353)
QUESTION = b"\x05_http\x04_tcp\x05local\x00\x00\x0c\x00\x01"
QUERY = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + QUESTION
PTR = b"\xc0\x0c"  # Points at the name in QUESTION.


def record(owner, kind, data, ttl=10):
    return owner + struct.pack("!HHIH", kind, 1, ttl, len(data)) + data


def response():
    header = struct.pack("!6H", 0, 0x8400, 1, 1, 0, 3)
    instance = b"\x0bGHL-PRIVATE" + PTR
    host = b"\x0dProfiLux-HOME\x05local\x00"
    # Compress the service owner by pointing to the PTR answer's instance.
    owner = struct.pack("!H", 0xc000 + len(header + QUESTION + PTR) + 10)
    return (header + QUESTION + record(PTR, 12, instance)
            + record(owner, 33, struct.pack("!3H", 0, 0, 80) + host)
            + record(owner, 16, b"\x09brand=GHL\x0bname=SECRET")
            + record(host, 1, socket.inet_aton(PEER[0])))


class DiscoveryTests(unittest.TestCase):
    def browse(self, *responses, busy=False):
        with patch.object(sys, "argv", ["lab.py", "discover"]), \
                patch("lab_mdns.socket.socket") as udp, \
                patch("lab.socket.create_connection") as tcp, redirect_stdout(StringIO()) as report:
            sock = udp.return_value.__enter__.return_value
            if busy:
                sock.bind.side_effect = [OSError("PRIVATE"), None]
            sock.recvfrom.side_effect = [*responses, socket.timeout("PRIVATE")]
            lab.main()
            tcp.assert_not_called()
            udp.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect.assert_not_called()
            sock.sendto.assert_called_once_with(QUERY, ("224.0.0.251", 5353))
            if not busy:
                sock.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                                socket.inet_aton("224.0.0.251") + bytes(4))
        return report.getvalue()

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
