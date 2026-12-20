# SPDX-License-Identifier: Apache-2.0
"""Browse HTTP services or check one known controller. Never print network identifiers."""

from collections import Counter
import re
import socket
import struct
import time

HTTP = (b"_http", b"_tcp", b"local")
GROUP = ("224.0.0.251", 5353)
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


def _records(data):
    ident, flags, questions, answers, authority, extra = struct.unpack_from("!6H", data)
    if ident or flags not in (0x8000, 0x8400) or not answers or questions > 1:
        raise ValueError
    if questions and not data[12:].lower().startswith(QUESTION):
        raise ValueError
    pos = 12 + questions * len(QUESTION)
    instances = set()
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
                instances.add(name)
        elif kind == 33 and size > 6 and owner[1:] == HTTP:  # SRV
            target, end = _name(data, start + 6)
            if end == pos and target:
                port, = struct.unpack_from("!H", data, start + 4)
                services[owner] = (target, port)
        elif kind == 16 and owner[1:] == HTTP:  # TXT
            txt[owner] = _txt_marker(data[start:pos])
        elif kind == 1 and size == 4:  # A
            hosts.setdefault(owner, set()).add(data[start:pos])

    return instances, services, txt, hosts


def _summary(data, address):
    instances, services, txt, hosts = _records(data)
    if not instances:
        raise ValueError
    instance = min(instances)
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
    result.append("TXT: " + txt.get(instance, "none"))
    return "; ".join(result)


def _shape(label):
    """Keep product hints and coarse structure, not private text or digit counts."""
    marker = _marker(label)
    prefix = "" if marker == "other" else marker
    parts = re.findall(rb"[a-z]+|[0-9]+|[^a-z0-9]+", label[len(prefix):])
    return prefix + "".join("text" if p.isalpha() else "#" if p.isdigit() else "-"
                            for p in parts[:6])


def browse_http():
    """One LAN question, no host filter, direct queries or API connections."""
    print("### Local HTTP discovery")
    replies = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            try:
                sock.bind(("", GROUP[1]))
            except OSError:
                # A system responder may own 5353 exclusively. Ask from an
                # ephemeral port for unicast replies instead (RFC 6762, 5.1).
                sock.bind(("", 0))
                print("- One-shot mode: local mDNS port busy")
            else:
                membership = socket.inet_aton(GROUP[0]) + bytes(4)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            sock.sendto(QUERY, GROUP)
            stop = time.monotonic() + 4
            while (remaining := stop - time.monotonic()) > 0:
                sock.settimeout(remaining)
                data, source = sock.recvfrom(9000)
                if source[1] != GROUP[1]:
                    continue
                try:
                    instances, services, txt, hosts = _records(data)
                except (IndexError, ValueError, struct.error):
                    continue
                # Merge repeated and split answers only within the same responder.
                names, endpoints, markers, addresses = replies.setdefault(source[0], (set(), {}, {}, {}))
                names.update(instances)
                endpoints.update(services)
                markers.update(txt)
                for host, ips in hosts.items():
                    addresses.setdefault(host, set()).update(ips)
    except (TimeoutError, socket.timeout):
        pass
    except OSError:
        print("- Discovery unavailable. Check local network access.")
        raise SystemExit(1) from None
    rows = Counter()
    for sender, (instances, services, txt, hosts) in replies.items():
        for instance in instances:
            host_shape = port = match = "-"
            if instance in services:
                host, number = services[instance]
                host_shape = _shape(host[0])
                port = str(number) if number in (80, 443) else "other"
                if host in hosts:
                    match = "yes" if socket.inet_aton(sender) in hosts[host] else "no"
            rows[_shape(instance[0]), host_shape, port, txt.get(instance, "none"), match] += 1
    if not rows:
        print("- No HTTP services observed. Discovery is inconclusive.")
        return
    print(f"- HTTP services observed: {sum(rows.values())}")
    print("\n| Count | Instance pattern | Host pattern | HTTP port | TXT marker | IPv4 matched sender |")
    print("|---|---|---|---|---|---|")
    for row, count in sorted(rows.items()):
        print(f"| {count} | {' | '.join(row)} |")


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
            sock.sendto(QUERY, GROUP if multicast else peer)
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
