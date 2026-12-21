# SPDX-License-Identifier: Apache-2.0
"""Browse HTTP services and optionally compare controller addresses locally."""

from collections import Counter, defaultdict
import ipaddress
import re
import socket
import struct
import sys
import time

HTTP = (b"_http", b"_tcp", b"local")
GROUP = ("224.0.0.251", 5353)
PRIVATE_LANS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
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
            labels.append(data[pos + 1:pos + 1 + size])
            pos += 1 + size
        else:
            raise ValueError
    raise ValueError


def _marker(label):
    for prefix in ("ProfiLux", "GHLDEV", "GHL"):
        if label.lower().startswith(prefix.lower().encode("ascii")):
            return prefix
    return "other"


def _merge_txt(fields, owner, data):
    # RFC 6763 section 6.1: both empty encodings mean no data. A later
    # placeholder must not hide data already seen during this browse.
    if data in (b"", b"\0"):
        fields.setdefault(owner, b"")
    else:
        fields[owner] = data


def _txt_fields(data):
    pos = 0
    while pos < len(data):
        end = pos + 1 + data[pos]
        if end > len(data):
            yield b"malformed", b""
            return
        key, _, value = data[pos + 1:end].partition(b"=")
        if key:
            yield key.lower(), value
        pos = end


def _txt_marker(data):
    if data is None:
        return "none"
    for key, value in _txt_fields(data):
        if key in (b"brand", b"vendor", b"manufacturer", b"model", b"product", b"device"):
            marker = _marker(value)
            if marker != "other":
                return marker
    return "no brand marker" if data else "empty"


def _records(data):
    ident, flags, questions, answers, authority, extra = struct.unpack_from("!6H", data)
    if ident or flags not in (0x8000, 0x8400) or not answers or questions > 1:
        raise ValueError
    if questions and not data[12:].lower().startswith(QUESTION):
        raise ValueError
    pos = 12 + questions * len(QUESTION)
    instances = {}
    services, txt, hosts = {}, {}, {}
    for i in range(answers + authority + extra):
        owner, pos = _name(data, pos)
        owner = tuple(part.lower() for part in owner)
        kind, cls, ttl, size = struct.unpack_from("!HHIH", data, pos)
        start = pos + 10
        pos = start + size
        if pos > len(data):
            raise ValueError
        if not ttl or cls & 0x7fff != 1:
            continue
        if kind == 12 and i < answers and owner == HTTP:  # PTR
            name, end = _name(data, start)
            key = tuple(part.lower() for part in name)
            if end == pos and len(key) == 4 and key[1:] == HTTP:
                instances[key] = (name[0], ttl)
        elif kind == 33 and size > 6 and owner[1:] == HTTP:  # SRV
            target, end = _name(data, start + 6)
            if end == pos and target:
                port, = struct.unpack_from("!H", data, start + 4)
                services[owner] = (tuple(part.lower() for part in target), port, b".".join(target))
        elif kind == 16 and owner[1:] == HTTP:  # TXT
            _merge_txt(txt, owner, data[start:pos])
        elif kind == 1 and size == 4:  # A
            hosts.setdefault(owner, set()).add(data[start:pos])

    return instances, services, txt, hosts


def _summary(data, address, *, private=False):
    instances, services, txt, hosts = _records(data)
    if not instances:
        raise ValueError
    if private:
        return "\n".join(_service_details(names, services.get(instance), txt.get(instance))
                         for instance, names in instances.items())
    instance = min(instances)
    # Report only fixed categories, never a name, identifier, TXT key or value.
    result = ["PTR reply observed", "instance prefix: " + _marker(instance[0])]
    if instance in services:
        host, port, _ = services[instance]
        result.append("host prefix: " + _marker(host[0]))
        result.append("HTTP port: " + (str(port) if port in (80, 443) else "other"))
        if host in hosts:
            match = socket.inet_aton(str(address)) in hosts[host]
            result.append("IPv4: " + ("matched" if match else "different"))
        else:
            result.append("IPv4: not included")
    else:
        result.append("SRV: not included")
    result.append("TXT: " + _txt_marker(txt.get(instance)))
    return "; ".join(result)


def _shape(label):
    """Keep product hints and coarse structure, not private text or digit counts."""
    marker = _marker(label)
    prefix = "" if marker == "other" else marker
    parts = re.findall(rb"[a-z]+|[0-9]+|[^a-z0-9]+", label[len(prefix):])
    return prefix + "".join("text" if p.isalpha() else "#" if p.isdigit() else "-"
                            for p in parts[:6])


def _route_ip(peer):
    """Ask the OS for the outbound adapter. UDP connect sends no datagram."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        route.connect((peer, GROUP[1]))
        return socket.inet_aton(route.getsockname()[0])


def _interfaces(known):
    peers = [socket.inet_ntoa(ip) for ip in known]
    if not peers and sys.platform == "win32":
        # Select the unicast adapter via TEST-NET, not a stale multicast route.
        peers = ["192.0.2.1"]
    adapters = set()
    for peer in peers:
        try:
            adapters.add(_route_ip(peer))
        except OSError:
            pass  # An isolated LAN may have no default unicast route.
    return sorted(adapters) or [bytes(4)]


def _browse_packets(sock, interfaces):
    """Four rounds, one listen window. Incoming traffic never restarts the clock."""
    start = time.monotonic()
    for end in (1, 3, 7, 15):
        if time.monotonic() >= start + end:
            continue
        for local in interfaces:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, local)
            sock.sendto(QUERY, GROUP)
        while (remaining := start + end - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                data, source = sock.recvfrom(9000)
            except (TimeoutError, socket.timeout):
                break
            if source[1] != GROUP[1]:
                continue
            try:
                records = _records(data)
            except (IndexError, ValueError, struct.error):
                continue
            yield time.monotonic() - start, socket.inet_aton(source[0]), records


def _detail(raw):
    # Device strings can include a literal address or terminal control characters.
    text = raw.decode("utf-8", "replace")
    return ascii(re.sub(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", "[IP]", text))


def _txt_details(data):
    if data is None:
        return "none"
    fields = []
    for key, value in _txt_fields(data):
        if key in (b"brand", b"vendor", b"manufacturer", b"model", b"product", b"device",
                   b"version", b"ver", b"fw", b"firmware", b"type", b"api", b"md"):
            fields.append(_detail(key + b"=" + value))
        else:
            fields.append(f"{_detail(key)} ({len(value)} bytes)")
    return ", ".join(fields) or ("unrecognized data" if data else "empty")


def _service_details(names, service, data):
    name, ttl = names
    lines = [f"  Instance: {_detail(name)}; PTR TTL: {ttl}s"]
    if service:
        _, port, target = service
        lines.append(f"  Host: {_detail(target)}; port: {port}")
    lines.append("  TXT: " + _txt_details(data))
    return "\n".join(lines)


def browse_http(known=(), *, direct=False, identify=None):
    """Browse every sender, then optionally check eligible HTTP services."""
    print("### Local HTTP discovery")
    replies = {}
    sightings = defaultdict(list)
    try:
        interfaces = _interfaces(known)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            try:
                sock.bind(("", GROUP[1]))
            except OSError:
                # A system responder may own 5353 exclusively. Request unicast replies.
                sock.bind(("", 0))
                print("- One-shot mode: local mDNS port busy")
            else:
                for local in interfaces:
                    membership = socket.inet_aton(GROUP[0]) + local
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            for elapsed, sender, records in _browse_packets(sock, interfaces):
                instances, services, txt, hosts = records
                # Merge repeated and split answers only within the same responder.
                names, endpoints, fields, addresses = replies.setdefault(sender, ({}, {}, {}, {}))
                names.update(instances)
                endpoints.update(services)
                for owner, value in txt.items():
                    _merge_txt(fields, owner, value)
                for host, ips in hosts.items():
                    addresses.setdefault(host, set()).update(ips)
                for instance in instances:
                    sightings[sender, instance].append(elapsed)
    except OSError:
        print("- Discovery unavailable. Check local network access.")
        raise SystemExit(1) from None

    labels = {ip: f"GHL {i}" for i, ip in enumerate(known, 1)}
    _report(replies, sightings, labels)
    if identify:
        return _identify(replies, labels, identify)
    if direct:
        print("\n### Direct mDNS (not multicast discoveries)")
        for ip, label in labels.items():
            result = check_http_service(socket.inet_ntoa(ip), time.monotonic() + 1, private=True)
            print(f"{label}:\n{result}")


def _identify(replies, labels, identify):
    """Decide once per sender, after even the last split TXT record has arrived."""
    print("\n### WebSocket identification (port 80)")
    targets = []
    for index, sender in enumerate(labels or replies, 1):
        if sender not in replies or not replies[sender][0]:
            if sender in labels:
                print(f"- {labels[sender]}: skipped (no multicast HTTP service).")
            continue
        names, services, txt, hosts = replies[sender]
        address = ipaddress.IPv4Address(sender)
        label = labels.get(sender, f"Device {index} ({_shape(min(names)[0])})")
        if any(txt.values()):
            print(f"- {label}: skipped (HTTP TXT data present).")
        elif not any(address in net for net in PRIVATE_LANS):
            print(f"- {label}: skipped (not a private LAN address).")
        elif not any(port == 80 and hosts.get(host) == {sender}
                     for name, (host, port, _) in services.items() if name in names):
            print(f"- {label}: skipped (need port 80 and matching IPv4).")
        else:
            targets.append((label, address))
    if not targets:
        print("- No eligible controllers. No WebSocket opened.")
    elif len(targets) > 8:
        print("- More than 8 candidates. Limit the check with --known. No WebSocket opened.")
    else:
        for label, address in targets:
            print(f"- {label}: {identify(address)}")
        return targets
    return []


def _report(replies, sightings, labels):
    matched = set()
    details = []
    rows = Counter()
    for (sender, instance), times in sightings.items():
        names, services, txt, hosts = replies[sender]
        data = txt.get(instance)
        host_shape = port = match = "-"
        ips = set()
        if instance in services:
            host, number, _ = services[instance]
            host_shape = _shape(host[0])
            port = str(number) if number in (80, 443) else "other"
            ips = hosts.get(host, set())
            if ips:
                match = "yes" if sender in ips else "no"
        row = (_shape(instance[0]), host_shape, port, _txt_marker(data), match)
        if labels:
            origin = labels.get(sender, "other")
            advertised = ", ".join(labels[ip] for ip in labels if ip in ips)
            advertised = advertised or ("other" if ips else "-")
            row += (origin, advertised)
            hits = labels.keys() & (ips | {sender})
            if hits:
                matched.update(hits)
                details.append(f"Sender: {origin}; advertised: {advertised}")
                details.append(_service_details(names[instance], services.get(instance), data))
                observed = ", ".join(f"{t:.2f}" for t in times[:12])
                details.append(f"  PTR replies: {len(times)}; times (s): {observed}")
        rows[row] += 1

    print(f"- HTTP services observed: {len(sightings)} (15 seconds)")
    if rows:
        columns = ["Count", "Instance pattern", "Host pattern", "HTTP port", "TXT marker",
                   "IPv4 matched sender"]
        if labels:
            columns += ["Known sender", "Known advertised IPv4"]
        print("\n| " + " | ".join(columns) + " |")
        print("|" + "---|" * len(columns))
        for row, count in sorted(rows.items()):
            print(f"| {count} | {' | '.join(row)} |")
    else:
        print("- No HTTP services observed. Discovery is inconclusive.")
    if labels:
        print("\n### Private controller comparison")
        for ip, label in labels.items():
            if ip not in matched:
                print(f"{label}: no matching HTTP service observed")
        for line in details:
            print(line)


def check_http_service(address, deadline, *, multicast=False, private=False):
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
                local = _route_ip(peer[0])
                sock.bind((socket.inet_ntoa(local), 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, local)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sock.sendto(QUERY, GROUP if multicast else peer)
            while (remaining := stop - time.monotonic()) > 0:
                sock.settimeout(remaining)
                data, source = sock.recvfrom(4096)
                if source != peer:
                    continue
                try:
                    return _summary(data, address, private=private)
                except (IndexError, ValueError, struct.error):
                    result = "no matching reply"
    except (TimeoutError, socket.timeout):
        pass
    except OSError:
        return "network error"
    return result
