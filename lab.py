#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile and exercise the same C poll on a LAN connection or a transcript."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import time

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


def report_field(read, request):
    """Allow only field-specific data. Never copy a raw reply to the report."""
    reply = read(request)
    if re.fullmatch(r"NACK \(-[0-9]{3}\)", reply):
        return reply
    if request == GHL_SERIAL:
        # Only compare lossless ASCII identifiers that fit the connector contract.
        if re.fullmatch(r"ACK <[0-9]{1,39}>", reply):
            kind = "numeric"
        elif re.fullmatch(r'ACK <"[A-Za-z0-9._-]{1,39}">', reply):
            kind = "text"
        else:
            return "unrecognized (hidden)"
        if read(request) != reply:
            raise ReportStopped("Could not confirm the same serial on reconnect (hidden).")
        return f"{kind} (hidden); matched on reconnect"
    elif request == "GET SYSTEM FIRMWARE":
        version = re.fullmatch(r'ACK <("?)V?([0-9]{1,2}\.[0-9]{1,3})\1>', reply)
        if version:
            return version[2]
    elif request.startswith("GET SENSOR[") and GHL_NUMERIC_REPLY.fullmatch(reply):
        value = reply[5:-1]
        if len(value) <= 12:
            return value
    return "unrecognized (hidden)"


def check_http_service(address, deadline):
    """Ask only this IP about _http._tcp.local. Silence does not rule out multicast."""
    # Direct unicast mDNS (RFC 6762 sections 5.5 and 6.7). Never browse the LAN.
    name = b"\x05_http\x04_tcp\x05local\x00"
    ptr_in = struct.pack("!HH", 12, 1)
    question = name + ptr_in
    query = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + question
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "not checked"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((str(address), 5353))
            sock.settimeout(min(1, remaining))
            sock.send(query)
            data = sock.recv(4096)
    except OSError:
        return "no reply observed"

    # Recognize only the first PTR answer, never follow names or export TXT data.
    unknown = "no matching reply"
    if len(data) < 12:
        return unknown
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", data)
    if ident or flags not in (0x8000, 0x8400) or not answers or questions > 1:
        return unknown
    body = data[12:].lower()
    pointer = b"\xc0\x0c"  # Compressed name pointing to byte 12.
    if questions:
        if not body.startswith(question):
            return unknown
        body = body[len(question):]
        if body.startswith(pointer):
            body = name + body[2:]
    if not body.startswith(question) or len(body) < len(question) + 6:
        return unknown
    ttl, size = struct.unpack_from("!IH", body, len(question))
    target = body[len(question) + 6:][:size]
    if (ttl and len(target) == size and target and 0 < target[0] <= 63
            and target[1 + target[0]:] in (name, pointer)):
        return "PTR reply observed"
    return unknown


def probe_report(address, port):
    """One controller, one GET at a time. No captures, traces or uploads."""
    deadline = time.monotonic() + 30
    frames = set()
    slots = {}
    system = {}
    stopped = None

    def read(request):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        # Isolate responses: some controllers omit the line ending or close
        # after one GET. A delayed reply must never be assigned to another field.
        with socket.create_connection((str(address), port), timeout=min(3, remaining)) as sock:
            reply, framing = read_field(sock, request, deadline)
        frames.add(framing)
        if reply == "NACK (-105)":
            raise ReportStopped("NACK (-105). Check read-only API access.")
        return reply

    def sensor(index, suffix=""):
        value = report_field(read, f"GET SENSOR[{index}] ACTVALUE{suffix}")
        slots.setdefault(index, []).append(value)

    def has_value(fields):
        return any(not field.startswith(("NACK", "unrecognized")) for field in fields)

    try:
        sensor(0)
        if not address.is_loopback:
            system["Direct mDNS (`_http._tcp`)"] = check_http_service(address, deadline)
        system["Serial read"] = report_field(read, GHL_SERIAL)
        system["Controller firmware"] = report_field(read, "GET SYSTEM FIRMWARE")
        for index in range(1, 32):
            sensor(index)
        # GHL documents both spellings. If no short read worked, try the
        # indexed form even on slots that rejected the short form.
        indexed_only = not any(map(has_value, slots.values()))
        for index, fields in slots.items():
            if indexed_only or has_value(fields):
                sensor(index, "[0]")
            if has_value(fields):
                sensor(index, "[1]")
                sensor(index, "[2]")
    except ReportStopped as exc:
        stopped = str(exc)
    except (TimeoutError, socket.timeout):
        stopped = "Timed out waiting for a reply."
    except OSError:
        stopped = "Connection failed. Check the local network and read-only API access."
    except ValueError:
        stopped = "Incomplete or invalid reply (hidden)."

    print("### ProfiLux read-only report")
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
        print("\n| Sensor | ACTVALUE | [0] | [1] | [2] | GHL Connect type / unit |")
        print("|---|---|---|---|---|---|")
        for index, values in readings.items():
            cells = values + ["-"] * (4 - len(values))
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


def live(args, folder):
    if not 1 <= args.port <= 65535:
        raise ValueError("port must be in 1..65535")
    if args.command == "probe" and args.sensor < 0:
        raise ValueError("sensor index must be non-negative")
    if args.command == "live" and args.record and args.record.resolve().is_relative_to(ROOT):
        raise ValueError("record outside this repository; raw captures contain private data")
    try:
        address = ipaddress.IPv4Address(args.host)
    except ipaddress.AddressValueError:
        raise ValueError("use a local IPv4 address without a port") from None
    if not (address.is_loopback or address.is_link_local or any(
            address in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
        raise ValueError("use a local IPv4 address")
    if args.command == "probe" and args.report:
        return probe_report(address, args.port)
    binary = build(folder, args.connector) if args.command == "live" else None
    history = []
    with socket.create_connection((str(address), args.port), timeout=3) as sock:
        deadline = time.monotonic() + 30

        def exchange(request):
            reply, framing = read_field(sock, request, deadline)
            history.append([request, reply])
            return reply, framing

        if args.command == "probe":
            request = f"GET SENSOR[{args.sensor}] ACTVALUE"
            reply, framing = exchange(request)
            if GHL_NUMERIC_REPLY.fullmatch(reply):
                print(f"Connected ({framing}). Sensor {args.sensor}: {reply[5:-1]} (type and unit unknown)")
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
    commands.add_parser("test", help="build and replay every connector")
    replay_cmd = commands.add_parser("replay", help="check one offline transcript")
    replay_cmd.add_argument("connector")
    replay_cmd.add_argument("case", type=Path)
    replay_cmd.add_argument("-v", "--verbose", action="store_true", help="print each GET request and reply to stderr")
    probe = commands.add_parser("probe", help="check a ProfiLux sensor read without a driver")
    mode = probe.add_mutually_exclusive_group()
    mode.add_argument("--sensor", type=int, default=0, help="known sensor index (default: 0)")
    mode.add_argument("--report", action="store_true",
                      help="read up to 32 slots and print a GitHub report including numeric values")
    run = commands.add_parser("live", help="poll one local controller once")
    run.add_argument("connector")
    run.add_argument("--record", type=Path, help="write a private transcript (includes IDs)")
    run.add_argument("-v", "--verbose", action="store_true", help="print each GET request and reply to stderr")
    for cmd in (probe, run):
        cmd.add_argument("host", help="controller LAN IPv4 address")
        cmd.add_argument("--port", default=10002, type=int)
    args = parser.parse_args()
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
