# SPDX-License-Identifier: Apache-2.0
"""Synthetic DNS-SD replies only. No packets leave the test process."""

import socket
import struct
import time
import unittest
from unittest.mock import patch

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
