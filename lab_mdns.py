# SPDX-License-Identifier: Apache-2.0
"""One HTTP service question. Only summarize answers from the supplied controller."""

import socket
import struct
import time

HTTP = (b"_http", b"_tcp", b"local")
QUESTION = b"\x05_http\x04_tcp\x05local\x00" + struct.pack("!HH", 12, 1)  # PTR IN
QUERY = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + QUESTION


def _name(data, pos):
    """Read DNS labels, including backward compression pointers (RFC 1035, 4.1.4)."""
    labels = []
    end = None
    limit = pos
    for _ in range(128):
        size = data[pos]
        if not size:
            return tuple(labels), end or pos + 1
        if size >= 192:
            pointer = ((size & 63) << 8) | data[pos + 1]
            if not 12 <= pointer < limit:
                raise ValueError
            end = end or pos + 2
            pos = limit = pointer
        elif size <= 63:
            labels.append(data[pos + 1:pos + 1 + size].lower())
            pos += 1 + size
        else:
            raise ValueError
    raise ValueError


def _marker(label):
    for prefix in ("ProfiLux", "GHLDEV", "GHL"):
        if label.startswith(prefix.lower().encode("ascii")):
            return prefix
    return "other"


def _txt_marker(data):
    # TXT is length-prefixed. A substring in an arbitrary value is not a brand.
    pos = 0
    while pos < len(data):
        end = pos + 1 + data[pos]
        if end > len(data):
            return "malformed"
        key, _, value = data[pos + 1:end].lower().partition(b"=")
        if key in (b"brand", b"vendor", b"manufacturer", b"model", b"product", b"device"):
            marker = _marker(value)
            if marker != "other":
                return marker
        pos = end
    return "no brand marker" if data else "none"


def _summary(data, address):
    ident, flags, questions, answers, authority, extra = struct.unpack_from("!6H", data)
    if ident or flags not in (0x8000, 0x8400) or not answers or questions > 1:
        raise ValueError
    if questions and not data[12:].lower().startswith(QUESTION):
        raise ValueError
    pos = 12 + questions * len(QUESTION)
    instance = None
    services, txt, hosts = {}, {}, {}
    for i in range(answers + authority + extra):
        owner, pos = _name(data, pos)
        kind, cls, ttl, size = struct.unpack_from("!HHIH", data, pos)
        start = pos + 10
        pos = start + size
        if pos > len(data):
            raise ValueError
        if not ttl or cls & 0x7fff != 1:
            continue
        if kind == 12 and i < answers and owner == HTTP:  # PTR
            name, end = _name(data, start)
            if end == pos and len(name) == 4 and name[1:] == HTTP:
                instance = name
        elif kind == 33 and size > 6:  # SRV
            target, end = _name(data, start + 6)
            if end == pos and target:
                port, = struct.unpack_from("!H", data, start + 4)
                services[owner] = (target, port)
        elif kind == 16:  # TXT
            txt[owner] = data[start:pos]
        elif kind == 1 and size == 4:  # A
            hosts.setdefault(owner, set()).add(data[start:pos])

    if not instance:
        raise ValueError
    # Report only fixed categories, never a name, identifier, TXT key or value.
    result = ["PTR reply observed", "instance prefix: " + _marker(instance[0])]
    if instance in services:
        host, port = services[instance]
        result.append("host prefix: " + _marker(host[0]))
        result.append("HTTP port: " + (str(port) if port in (80, 443) else "other"))
        if host in hosts:
            match = socket.inet_aton(str(address)) in hosts[host]
            result.append("IPv4: " + ("matched" if match else "different"))
        else:
            result.append("IPv4: not included")
    else:
        result.append("SRV: not included")
    result.append("TXT: " + _txt_marker(txt.get(instance, b"")))
    return "; ".join(result)


def check_http_service(address, deadline, *, multicast=False):
    """Direct or one-shot multicast DNS (RFC 6762, sections 5.5 and 5.1)."""
    peer = (str(address), 5353)
    stop = min(deadline, time.monotonic() + (2 if multicast else 1))
    if stop <= time.monotonic():
        return "not checked"
    result = "no reply observed"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            if multicast:
                # Choose the controller's interface, not a VPN or another adapter.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                    route.connect(peer)
                    local = route.getsockname()[0]
                sock.bind((local, 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.sendto(QUERY, ("224.0.0.251", 5353) if multicast else peer)
            while (remaining := stop - time.monotonic()) > 0:
                sock.settimeout(remaining)
                data, source = sock.recvfrom(4096)
                if source != peer:
                    continue
                try:
                    return _summary(data, address)
                except (IndexError, ValueError, struct.error):
                    result = "no matching reply"
    except (TimeoutError, socket.timeout):
        pass
    except OSError:
        return "network error"
    return result
