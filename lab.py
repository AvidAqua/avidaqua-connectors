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
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
DRIVERS = ROOT / "connectors"
MAX_REPLY = 512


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


def poll(binary, exchange):
    with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="ascii") as proc:
        for line in proc.stdout:
            if not line.startswith("GET "):
                break
            request = line.rstrip("\n")
            if not re.fullmatch(r"GET [A-Z][A-Z0-9_\[\] .]{0,94}", request):
                raise ValueError("invalid read request")
            reply = exchange(request)
            if reply is None:  # Simulate a lost connection at this request.
                proc.stdin.close()
                continue
            if not (isinstance(reply, str) and 0 < len(reply) <= MAX_REPLY
                    and reply.isascii() and reply.isprintable()):
                raise ValueError("expected a single printable ASCII reply")
            proc.stdin.write(reply + "\n")
            proc.stdin.flush()
        else:
            raise ValueError("connector exited without a result")

        rows = []
        for row in proc.stdout:
            channel, label, unit, value = row.rstrip("\n").split("\t")
            rows.append([channel, label, unit, None if value == "-" else float(value)])
        if proc.wait() != 0:
            raise ValueError("connector crashed")
        if line == "REJECT\n" and not rows:
            return None
        if not line.startswith("OK\t") or not rows:
            raise ValueError("invalid runner output")
        return {"device_id": line[3:].rstrip("\n"), "readings": rows}


def replay(binary, path, *, check_disconnects=False):
    case = json.loads(path.read_text(encoding="utf-8"))
    script = iter(case["exchange"])

    def respond(request):
        expected, reply = next(script, (None, None))
        if request != expected:
            raise ValueError(f"{path}: expected {expected!r}, got {request!r}")
        return reply

    result = poll(binary, respond)
    if list(script) or result != case["expect"]:
        raise ValueError(f"{path}: unconsumed requests or readings differ from expected")
    if result and check_disconnects:
        # Drop each reply in turn, including after the first good reading.
        for index, (request, _) in enumerate(case["exchange"]):
            prefix = iter(case["exchange"][:index])
            if poll(binary, lambda _: next(prefix, (None, None))[1]) is not None:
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
    if args.command == "live" and args.record and args.record.resolve().is_relative_to(ROOT):
        raise ValueError("record outside this repository; raw captures contain private data")
    address = ipaddress.IPv4Address(args.host)
    if not (address.is_loopback or address.is_link_local or any(
            address in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
        raise ValueError("use a local IPv4 address")
    binary = build(folder, args.connector) if args.command == "live" else None
    history = []
    with socket.create_connection((str(address), args.port), timeout=3) as sock:
        deadline = time.monotonic() + 30

        def exchange(request):
            sock.sendall((request + "\n").encode("ascii"))
            line = bytearray()
            while len(line) <= MAX_REPLY + 1:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("poll deadline exceeded")
                sock.settimeout(min(3, remaining))
                chunk = sock.recv(1024)
                if not chunk:
                    raise ValueError("connection closed before end of reply")
                line.extend(chunk)
                if b"\n" in chunk:
                    if line.index(b"\n") != len(line) - 1:
                        raise ValueError("unexpected data after reply")
                    line.pop()
                    reply = line.removesuffix(b"\r").decode("ascii")
                    if len(reply) <= MAX_REPLY:
                        history.append([request, reply])
                        return reply
                    break
            raise ValueError("reply too long")

        if args.command == "probe":
            reply = exchange("GET SENSOR[0] ACTVALUE")
            if not re.fullmatch(r"ACK <[+-]?[0-9]+(?:\.[0-9]+)?>", reply):
                raise ValueError("no numeric ACK; check API access and sensor 0")
            print(f"Sensor 0: {reply[5:-1]} (raw value, units not established)")
            return

        result = poll(binary, exchange)
        if not result:
            raise ValueError("connector rejected poll")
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
    probe = commands.add_parser("probe", help="check a ProfiLux sensor read without a driver")
    run = commands.add_parser("live", help="poll one local controller once")
    run.add_argument("connector")
    run.add_argument("--record", type=Path, help="write a private transcript (includes IDs)")
    for cmd in (probe, run):
        cmd.add_argument("host", help="controller LAN IPv4 address")
        cmd.add_argument("--port", default=10002, type=int)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        if args.command == "test":
            test(folder)
        elif args.command == "replay":
            replay(build(folder, args.connector), args.case)
        else:
            live(args, folder)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
