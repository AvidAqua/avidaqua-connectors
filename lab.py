#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile and exercise the same C poll on a LAN connection or a transcript."""

import argparse
from contextlib import contextmanager
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time

from lab_mdns import PRIVATE_LANS, browse_http, check_http_service

ROOT = Path(__file__).resolve().parent
DRIVERS = ROOT / "connectors"
MAX_REPLY = 512  # TCP bound also applies to the standalone, compiler-free probe.
GHL_FRAME_GRACE_SECONDS = 0.15
GHL_COMPLETE_REPLY = re.compile(
    rb'^(?:ACK <[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)>|ACK <"[^"\r\n]*">|NACK \(-[0-9]+\))$'
)
GHL_NUMERIC_REPLY = re.compile(r"ACK <[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)>")
GHL_NACK_REPLY = re.compile(r"NACK \(-[0-9]+\)")
GHL_SERIAL = "GET SYSTEM SERIALNUMBER"
GHL_FIRMWARE = "GET SYSTEM FIRMWARE"
GHL_VERSION = re.compile(r'ACK <("?)V?([0-9]{1,2}\.[0-9]{1,3})\1>')


def compile_c(binary, *sources):
    subprocess.run([
        os.getenv("CC", "cc"), "-std=c99", "-Wall", "-Wextra", "-Werror",
        "-Wpedantic", "-Wswitch-enum", *shlex.split(os.getenv("CFLAGS", "")),
        "-Iinclude", "src/aa_connector.c", *sources, "-o", binary,
    ], cwd=ROOT, check=True)


def build(folder, name):
    source = DRIVERS / name / "connector.c"
    if not re.fullmatch("[a-z][a-z0-9_]{0,10}", name) or not source.is_file():
        raise ValueError(f"invalid or missing connector: {name}")
    binary = folder / name
    compile_c(binary, f"-DAA_DRIVER=aa_{name}", "tools/runner.c", source)
    return binary


def decode_reply(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("cp1252")
    except UnicodeDecodeError:
        if raw.startswith(b'ACK <"') and raw.endswith(b'">'):
            return raw.decode("cp1252", errors="replace")
        raise ValueError("reply has invalid character encoding") from None


def read_reply(sock, deadline):
    line = b""
    while b"\n" not in line:
        remaining = deadline - time.monotonic()
        complete = bool(GHL_COMPLETE_REPLY.fullmatch(line))
        if remaining <= 0:
            if complete:
                return line, "no newline"
            if line:
                raise ValueError(
                    f"Timed out waiting for end of reply "
                    f"(received {len(line)} bytes: {line[:64]!r})"
                )
            raise TimeoutError("poll deadline exceeded")
        sock.settimeout(min(GHL_FRAME_GRACE_SECONDS if complete else 3, remaining))
        try:
            chunk = sock.recv(1024)
        except (TimeoutError, socket.timeout):
            if complete:
                return line, "no newline"
            if line:
                raise ValueError(
                    f"Timed out waiting for end of reply "
                    f"(received {len(line)} bytes: {line[:64]!r})"
                ) from None
            raise
        if not chunk:
            if complete:
                return line, "no newline"
            raise ValueError("connection closed before end of reply")
        line += chunk
        if len(line) > MAX_REPLY + 2:
            raise ValueError("reply too long")
    body, _, extra = line.partition(b"\n")
    if extra:
        raise ValueError("unexpected data after reply")
    framing = "CRLF" if body.endswith(b"\r") else "LF"
    return body.removesuffix(b"\r"), framing


def read_field(sock, request, deadline):
    sock.sendall((request + "\n").encode("ascii"))
    body, framing = read_reply(sock, deadline)
    reply = decode_reply(body)
    if "\r" in reply or "\n" in reply:
        raise ValueError("unexpected control character in reply")
    if len(reply.encode("utf-8")) > MAX_REPLY:
        raise ValueError("reply too long")
    return reply, framing


class ReportStopped(Exception):
    """Fixed messages only. Never include a reply or an underlying exception."""


def report_field(request, reply):
    """Allow only field-specific data. Never copy a raw reply to the report."""
    if re.fullmatch(r"NACK \(-[0-9]{3}\)", reply):
        return reply
    if request == GHL_SERIAL:
        # Only recognize lossless ASCII identifiers that fit the connector contract.
        if re.fullmatch(r"ACK <[0-9]{1,39}>", reply):
            kind = "numeric"
        elif re.fullmatch(r'ACK <"[A-Za-z0-9._-]{1,39}">', reply):
            kind = "text"
        else:
            return "unrecognized (hidden)"
        return f"{kind} (hidden)"
    elif request == GHL_FIRMWARE:
        version = GHL_VERSION.fullmatch(reply)
        if version:
            return version[2]
    elif request.endswith(" DESCRIPTION"):
        if reply == 'ACK <"">':
            return "empty"
        if re.fullmatch(r'ACK <"[^"]+">', reply):
            return "set"
    elif request.startswith("GET SENSOR[") and GHL_NUMERIC_REPLY.fullmatch(reply):
        value = reply[5:-1]
        if len(value) <= 12:
            return value
    return "unrecognized (hidden)"


def discover_http(address, multicast):
    """Run before any API connection so a busy controller can't block discovery."""
    if address.is_loopback:
        print("- mDNS: not checked on loopback")
        return
    deadline = time.monotonic() + 3
    if multicast:
        result = check_http_service(address, deadline, multicast=True)
        print(f"- Multicast question (`_http._tcp`): {result}")
    result = check_http_service(address, deadline)
    print(f"- Direct mDNS (`_http._tcp`): {result}")


def websocket_read(ws, request, pattern, *, allow_greetings=False):
    """A text frame is one command. Accept a single reply or an identical pair."""
    ws.send(request)
    deadline = time.monotonic() + 3
    answer = None
    copies = 0
    for _ in range(8):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        try:
            frame = ws.recv(timeout=remaining)
        except TimeoutError:
            if answer is not None:
                return answer
            raise
        if not isinstance(frame, str):
            raise ReportStopped("Expected a WebSocket text reply.")
        line = frame.rstrip("\r\n")
        if allow_greetings and re.fullmatch(r"greetings client #[0-9]+", line):
            continue
        if line.startswith("server->count()"):
            if not allow_greetings or line != "server->count() #1":
                raise ReportStopped("Cannot isolate this WebSocket client.")
            continue
        if GHL_NACK_REPLY.fullmatch(line):
            raise ReportStopped("GET rejected (NACK).")
        if not pattern.fullmatch(line) or (answer is not None and line != answer):
            raise ReportStopped("Unexpected WebSocket reply.")
        # Some units send identical replies twice, others only once.
        copies += 1
        if copies > 2:
            raise ReportStopped("Too many WebSocket replies.")
        if answer is None:
            answer = line
            deadline = time.monotonic() + GHL_FRAME_GRACE_SECONDS
    raise ReportStopped("Too many WebSocket replies.")


@contextmanager
def ghl_websocket(address, ws_port):
    try:
        from websockets.exceptions import WebSocketException
        from websockets.sync.client import connect
    except ImportError:
        print("- WebSocket check not run. Requires Python 3.11+ and websockets 17.4.")
        raise SystemExit(1) from None

    logger = logging.Logger("probe")
    logger.disabled = True  # Library diagnostics may include private data.
    try:
        # Preconnect to the selected IP only; no proxy, redirects or reconnects.
        with socket.create_connection((str(address), ws_port), timeout=3) as transport, \
                connect(f"ws://{address}:{ws_port}/ghl-api/", sock=transport, proxy=None,
                        compression=None, max_size=MAX_REPLY, logger=logger,
                        open_timeout=3, close_timeout=1, ping_interval=None) as ws:
            yield ws
    except WebSocketException:
        raise ReportStopped("WebSocket unavailable or closed.") from None


def check_quiet(ws):
    """GHL can broadcast replies. Reject traffic between commands."""
    try:
        ws.recv(timeout=GHL_FRAME_GRACE_SECONDS)
    except TimeoutError:
        return
    raise ReportStopped("Unsolicited WebSocket traffic.")


def identify_ghl(address, ws_port=80):
    """Require the GHL greeting before sending one read-only capability check."""
    stage = "connection"
    try:
        with ghl_websocket(address, ws_port) as ws:
            stage = "greeting"
            hello = ws.recv(timeout=2)
            if not isinstance(hello, str) or not re.fullmatch(r"greetings client #[0-9]+", hello.rstrip("\r\n")):
                raise ReportStopped("Unexpected greeting.")
            stage = "client count"
            count = ws.recv(timeout=2)
            if not isinstance(count, str) or count.rstrip("\r\n") != "server->count() #1":
                raise ReportStopped("Cannot isolate this WebSocket client.")
            check_quiet(ws)
            stage = "switch read"
            websocket_read(ws, "GET SWITCHCHANNEL[0] ACTSTATE", re.compile(r"ACK <[01](?:\.0+)?>"))
    except (ReportStopped, OSError, EOFError, ValueError) as exc:
        detail = str(exc) if isinstance(exc, ReportStopped) else "No usable reply."
        return f"inconclusive at {stage}. {detail}"
    return "ProfiLux-compatible greeting and switch reply."


def probe_coexistence(address, port, ws_port=80):
    """Check alternating replies, not just two successful handshakes."""
    stage = "WebSocket connection"
    try:
        with ghl_websocket(address, ws_port) as ws:
            stage = "WebSocket firmware read"
            firmware = websocket_read(ws, GHL_FIRMWARE, GHL_VERSION, allow_greetings=True)
            print("- WebSocket before TCP: firmware read OK")
            stage = "TCP connection"
            with socket.create_connection((str(address), port), timeout=3) as sock:
                stage = "TCP sensor read"
                value, _ = read_field(sock, "GET SENSOR[0] ACTVALUE", time.monotonic() + 3)
                if not GHL_NUMERIC_REPLY.fullmatch(value):
                    raise ReportStopped("Expected a numeric sensor reply.")
                print("- TCP with WebSocket open: sensor read OK")
                stage = "WebSocket clock read with TCP open"
                websocket_read(ws, "GET SYSTEM UNIXTIME", re.compile(r'ACK <"[0-9]{10}">'))
                print("- WebSocket with TCP open: clock read OK")
                stage = "TCP firmware cross-check"
                version, _ = read_field(sock, GHL_FIRMWARE, time.monotonic() + 3)
                if version != firmware:
                    raise ReportStopped("Firmware replies did not match.")
                check_quiet(ws)
    except (ReportStopped, OSError, EOFError, ValueError) as exc:
        detail = str(exc) if isinstance(exc, ReportStopped) else "No usable reply."
        print(f"- Coexistence: inconclusive at {stage}. {detail} No retry.")
        raise SystemExit(1) from None
    print("- Coexistence: alternating reads passed on both open connections.")


def probe_report(address, port):
    """One TCP session, one outstanding GET. Never retry a lost connection."""
    deadline = time.monotonic() + 30
    frames = set()
    slots = {}
    system = {}
    stopped = None

    def read(request):
        if time.monotonic() >= deadline:
            raise TimeoutError
        reply, framing = read_field(sock, request, deadline)
        if not GHL_COMPLETE_REPLY.fullmatch(reply.encode("utf-8")):
            raise ValueError
        frames.add(framing)
        if reply == "NACK (-105)":
            raise ReportStopped("NACK (-105). Check read-only API access.")
        return report_field(request, reply)

    def sensor(index, field="ACTVALUE"):
        value = read(f"GET SENSOR[{index}] {field}")
        slots.setdefault(index, []).append(value)

    def has_value(fields):
        # A name or setpoint alone is not a measurement.
        return any(not field.startswith(("NACK", "unrecognized")) for field in fields[:4])

    def collect():
        for index in range(32):
            sensor(index)
        system["Controller firmware"] = read(GHL_FIRMWARE)
        # GHL documents both spellings. If no short read worked, try the
        # indexed form even on slots that rejected the short form.
        indexed_only = not any(map(has_value, slots.values()))
        for index, fields in slots.items():
            if indexed_only or has_value(fields):
                sensor(index, "ACTVALUE[0]")
            if has_value(fields):
                sensor(index, "ACTVALUE[1]")
                sensor(index, "ACTVALUE[2]")
        # Optional metadata must not crowd out the live readings on slower units.
        for index, fields in slots.items():
            if has_value(fields):
                sensor(index, "DESVALUE")
                sensor(index, "DESCRIPTION")
        # No later field may consume a delayed numeric identifier.
        system["Serial read"] = read(GHL_SERIAL)

    try:
        with socket.create_connection((str(address), port), timeout=3) as sock:
            collect()
    except ReportStopped as exc:
        stopped = str(exc)
    except (TimeoutError, socket.timeout):
        stopped = "TCP timed out. Another client may be active. No retry."
    except OSError:
        stopped = "Connection failed. Check the local network and read-only API access."
    except ValueError:
        stopped = "Incomplete or invalid reply (hidden)."

    if stopped:
        print(f"- Partial report: {stopped}")
    for label, result in system.items():
        print(f"- {label}: {result}")
    if frames:
        print(f"- Reply framing: {', '.join(sorted(frames))}")
    print("- Model / network firmware (optional): ?")
    readings = {}
    other = {}
    for index, fields in slots.items():
        if has_value(fields):
            readings[index] = fields
        else:
            status = " / ".join(dict.fromkeys(fields))
            other.setdefault(status, []).append(index)
    for status, indices in other.items():
        if len(other) == 1:
            print(f"- {status} on {len(indices)} other sensor slots")
        else:
            print(f"- {status} on sensor slots: {', '.join(map(str, indices))}")
    if readings:
        print("\n| Sensor | ACTVALUE | [0] | [1] | [2] | Setpoint | Name | GHL Connect type / unit |")
        print("|---|---|---|---|---|---|---|---|")
        for index, values in readings.items():
            cells = values + ["-"] * (6 - len(values))
            print(f"| {index} | {' | '.join(cells)} | ? |")
    if stopped:
        raise SystemExit(1)


def poll(binary, exchange, *, verbose=False):
    with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as proc:
        # aa_get owns the query grammar. Only relay single GET lines.
        while (line := proc.stdout.readline()).startswith("GET "):
            request = line.rstrip("\n")
            if verbose:
                print(f"> {request}", file=sys.stderr)
            reply = exchange(request)
            if reply is None:  # Simulate a lost connection at this request.
                if verbose:
                    print("< (disconnect)", file=sys.stderr)
                proc.stdin.close()
                continue
            if not isinstance(reply, str) or "\n" in reply or "\r" in reply:
                raise ValueError("expected one reply line")
            if len(reply.encode("utf-8")) > MAX_REPLY:
                raise ValueError("reply too long")
            if verbose:
                print(f"< {reply}", file=sys.stderr)
            proc.stdin.write(reply + "\n")
            proc.stdin.flush()

        rows = []
        for row in proc.stdout:
            channel, label, unit, value = row.rstrip("\n").split("\t")
            rows.append([channel, label, unit, None if value == "-" else float(value)])
        if proc.wait() != 0:
            raise ValueError("connector crashed")
        if (line == "REJECT\n" or line.startswith("REJECT\t")) and not rows:
            reason = line[7:].rstrip("\n") if line.startswith("REJECT\t") else None
            return None, reason
        if not line.startswith("OK\t") or not rows:
            raise ValueError("connector exited without a valid result")
        return {"device_id": line[3:].rstrip("\n"), "readings": rows}, None


def difference(expected, actual, reason=None):
    if actual is None:
        detail = f" ({reason})" if reason else ""
        return f"connector rejected the poll{detail}; expected readings"
    if expected is None:
        return "expected rejection, but the connector accepted the poll"
    if expected["device_id"] != actual["device_id"]:
        return "controller ID changed"
    want, got = expected["readings"], actual["readings"]
    for i, (target, reading) in enumerate(zip(want, got), 1):
        if target[:2] != reading[:2]:
            return f"reading {i}: channel ID or label changed"
        if target != reading:
            return f"{reading[0]}: expected {target[3]} {target[2]}, got {reading[3]} {reading[2]}"
    return f"expected {len(want)} readings, got {len(got)}"


def replay(binary, path, *, check_disconnects=False, verbose=False):
    case = json.loads(path.read_text(encoding="utf-8"))
    script = iter(case["exchange"])

    def respond(request):
        expected, reply = next(script, ("end of case", None))
        if request != expected:
            raise ValueError(f"{path}: expected {expected!r}, got {request!r}")
        return reply

    result, reason = poll(binary, respond, verbose=verbose)
    for remaining in script:
        detail = f" ({reason})" if reason else ""
        raise ValueError(f"{path}: connector stopped before {remaining[0]}{detail}")
    if result != case["expect"]:
        raise ValueError(f"{path}: {difference(case['expect'], result, reason)}")
    if result and check_disconnects:
        # Drop each reply in turn, including after the first good reading.
        for index, (request, _) in enumerate(case["exchange"]):
            prefix = iter(case["exchange"][:index])
            disconnected, _ = poll(binary, lambda _: next(prefix, (None, None))[1])
            if disconnected is not None:
                raise ValueError(f"{path}: published after losing {request}")
    print(f"{binary.name}/{path.name}: " + ("matched" if result else "rejected as expected"))
    if result:
        display(result)
    return result is not None


def display(result):
    for channel, _, unit, value in result["readings"]:
        print(channel, unit, value if value is not None else "unavailable", sep="\t")


def test(folder):
    unit = folder / "unit-test"
    compile_c(unit, "tests/contract.c")
    subprocess.run([unit], check=True)
    for driver in sorted(DRIVERS.iterdir()):
        if not driver.is_dir():
            continue
        binary = build(folder, driver.name)
        results = [replay(binary, p, check_disconnects=True)
                   for p in sorted((driver / "cases").glob("*.json"))]
        if set(results) != {True, False}:
            raise ValueError(f"{driver.name}: need both accepted and rejected cases")
    subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT, check=True)


def local_address(host):
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        raise ValueError("use a local IPv4 address without a port") from None
    if not (address.is_loopback or address.is_link_local or any(address in net for net in PRIVATE_LANS)):
        raise ValueError("use a local IPv4 address")
    return address


def live(args, folder):
    if not 1 <= args.port <= 65535:
        raise ValueError("port must be in 1..65535")
    if args.command == "probe" and args.sensor is not None and args.sensor < 0:
        raise ValueError("sensor index must be non-negative")
    if args.command == "live" and args.record and args.record.resolve().is_relative_to(ROOT):
        raise ValueError("record outside this repository; raw captures contain private data")
    address = local_address(args.host)
    if args.command == "probe" and (args.report or args.discover or args.coexist):
        print("### ProfiLux read-only report")
        if args.discover or args.report:
            discover_http(address, args.discover)
        if args.coexist:
            return probe_coexistence(address, args.port)
        if args.report:
            return probe_report(address, args.port)
        return
    binary = build(folder, args.connector) if args.command == "live" else None
    history = []
    with socket.create_connection((str(address), args.port), timeout=3) as sock:
        deadline = time.monotonic() + 30

        def exchange(request):
            reply, framing = read_field(sock, request, deadline)
            history.append([request, reply])
            return reply, framing

        if args.command == "probe":
            index = args.sensor or 0
            request = f"GET SENSOR[{index}] ACTVALUE"
            reply, framing = exchange(request)
            if GHL_NUMERIC_REPLY.fullmatch(reply):
                print(f"Connected ({framing}). Sensor {index}: {reply[5:-1]} (type and unit unknown)")
                return
            if reply == "NACK (-105)":
                raise ValueError(
                    f"Controller returned {reply}. Check that read-only GHL API access is enabled, "
                    f"or compare {request} in the GHL test console."
                )
            if GHL_NACK_REPLY.fullmatch(reply):
                raise ValueError(
                    f"Controller returned {reply}. Try another --sensor index or compare {request} "
                    f"in the GHL test console."
                )
            raise ValueError(
                f"No numeric reply (got {reply[:64]!r}). Try {request} in the GHL test console."
            )

        result, reason = poll(binary, lambda req: exchange(req)[0], verbose=args.verbose)
        if not result:
            last = history[-1][0] if history else "no requests"
            detail = f"{reason}; last read: {last}" if reason else f"last read: {last}"
            raise ValueError(f"connector rejected the poll ({detail})")
        if args.record:
            fd = os.open(args.record, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump({"exchange": history, "expect": result}, file, indent=2)
                file.write("\n")
            print("Private capture: remove identifiers and verify values before sharing.")
        display(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    discover = commands.add_parser("discover", help="browse local HTTP services by mDNS for 15 seconds")
    discover.add_argument("--known", nargs="+", metavar="IP", default=[],
                          help="compare known controller IPs locally and include private service details")
    check = discover.add_mutually_exclusive_group()
    check.add_argument("--direct", action="store_true",
                       help="also ask each --known controller once by direct mDNS after browsing")
    check.add_argument("--identify", action="store_true",
                       help="check no-TXT candidates by WebSocket (only listed IPs with --known)")
    discover.add_argument("--show-addresses", action="store_true",
                          help="after blind identification, list checked IPs separately on stderr")
    commands.add_parser("test", help="build and replay every connector")
    replay_cmd = commands.add_parser("replay", help="check one offline transcript")
    replay_cmd.add_argument("connector")
    replay_cmd.add_argument("case", type=Path)
    replay_cmd.add_argument("-v", "--verbose", action="store_true", help="print each GET request and reply to stderr")
    probe = commands.add_parser("probe", help="check a ProfiLux sensor read without a driver")
    mode = probe.add_mutually_exclusive_group()
    mode.add_argument("--sensor", type=int, help="known sensor index (default: 0)")
    mode.add_argument("--report", action="store_true",
                      help="read up to 32 slots and print a GitHub report including numeric values")
    mode.add_argument("--coexist", action="store_true",
                      help="check alternating WebSocket and TCP reads (optional websockets package)")
    probe.add_argument("--discover", action="store_true",
                       help="test multicast and direct mDNS; alone, opens no API connection")
    run = commands.add_parser("live", help="poll one local controller once")
    run.add_argument("connector")
    run.add_argument("--record", type=Path, help="write a private transcript (includes IDs)")
    run.add_argument("-v", "--verbose", action="store_true", help="print each GET request and reply to stderr")
    for cmd in (probe, run):
        cmd.add_argument("host", help="controller LAN IPv4 address")
        cmd.add_argument("--port", default=10002, type=int)
    args = parser.parse_args()
    if args.command == "discover":
        known = [local_address(ip).packed for ip in args.known]
        if len(set(known)) != len(known):
            parser.error("give each known controller address only once")
        if args.direct and not known:
            parser.error("--direct requires --known")
        if args.show_addresses and (not args.identify or known):
            parser.error("--show-addresses requires --identify without --known")
        checked = browse_http(known, direct=args.direct, identify=identify_ghl if args.identify else None)
        if args.show_addresses and checked:
            sys.stdout.flush()
            print("Local check only (not part of the report):", file=sys.stderr)
            for label, address in checked:
                print(f"{label}: {address}", file=sys.stderr)
        return
    if args.command == "probe" and args.discover and args.sensor is not None:
        parser.error("use --discover alone or with --report or --coexist")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        if args.command == "test":
            test(folder)
        elif args.command == "replay":
            replay(build(folder, args.connector), args.case, verbose=args.verbose)
        else:
            live(args, folder)


if __name__ == "__main__":
    try:
        main()
    except (TimeoutError, ConnectionRefusedError):
        sys.exit("No reply. Check the controller IP, local network and read-only API access.")
    except (KeyError, TypeError, IndexError) as exc:
        sys.exit(f"Invalid case ({exc}). Compare it with connectors/example/cases/online.json.")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
