# AvidAqua Connectors

Local, read-only C connectors for aquarium controllers on your LAN.
You can build and test a connector without an InSight or a cloud account.

This v1 contract covers plain-text TCP `GET` protocols, starting with GHL
ProfiLux 4 and 4.1. Independent open-source project, not endorsed by GHL.
Keep your controller responsible for life support.

## Have a GHL ProfiLux?

Enable **read-only** [GHL API access](https://www.aquariumcomputer.com/software/ghl-api/)
(ProfiLux 4 firmware **7.52+** for serial number reads, ESP WiFi firmware
**7141+**; earlier 7.31+ firmware still works for this probe).
[Download the ZIP](https://github.com/AvidAqua/avidaqua-connectors/archive/refs/heads/main.zip)
and extract the whole folder. Open a terminal there. On macOS, Linux, or Windows
with Python 3.9+ and no C compiler, run this with your controller's LAN IP:

```sh
python3 lab.py probe 192.168.1.42 --report
```

On Windows, use `py lab.py probe 192.168.1.42 --report`.

Allow up to 30 seconds. The probe checks 32 sensor slots, compares the
serial number across two connections when available, and asks that IP
about its HTTP service (mDNS). It does not save or upload the report.

**To test automatic discovery** on a network you have permission to test,
add `--discover` after `--report`. This sends one `_http._tcp` question to
the local multicast group and ignores replies from other devices. A missing
reply does not rule out discovery.

The report includes **readings and setpoints**, firmware when available,
reply framing and error codes. The Name column says only `set` or `empty`
when readable. No IPs, serial numbers or personal names. Review it and
[paste just the report into issue #1](https://github.com/AvidAqua/avidaqua-connectors/issues/1).
Even a partial report helps. Leave out the command (it contains your IP).
Fill in any `?` fields you can verify in GHL Connect.

For just one reading, replace `--report` with `--sensor 0` (or another index).

> **Before writing a GHL driver:** GHL API 1.1 is reported to omit sensor
> types and units on generic `SENSOR[n]` channels. Confirm what your
> controller exposes on [issue #1](https://github.com/AvidAqua/avidaqua-connectors/issues/1)
> first so we can agree on channel mapping or contract changes before you
> write C.

## Write a connector

Start a branch in a Git clone of this repo. On macOS, Linux, or Windows via
WSL with a C99 compiler (`cc`), run the offline checks:

```sh
python3 lab.py test
```

The lab runs the C contract tests, replays every connector's cases, simulates
mid-poll disconnects, and runs loopback TCP tests.

1. Copy [connectors/example](connectors/example) to `connectors/ghl` (or your connector's short ID).
2. In `connector.c`, rename `aa_example` to `aa_ghl`. Replace the example
   commands with documented reads using the [three poll functions](include/aa_connector.h):
   `aa_get` requests a field, `aa_identify` sets the stable controller ID,
   and `aa_add` reports a reading (`temp_c`, `ph`, `orp_mv`, `salinity_ppt`,
   or `salinity_psu`).
3. Replace [the cases](connectors/example/cases) with synthetic requests,
   replies, and expected readings. Include both accepted and rejected cases.
   A `null` value means unavailable; `"expect": null` rejects the whole poll.
   Run `python3 lab.py test` again.

The host owns TCP framing and transcodes device text (such as CP1252 labels)
to UTF-8. Drivers receive single UTF-8 replies and emit canonical units.
No credentials or writes. Never guess a sensor type or unit.

## Check and submit

Review the C code before running it against real hardware. To run one live
poll on your controller:

```sh
python3 lab.py live ghl 192.168.1.42
```

Add `-v` to print the local `GET` requests and replies to `stderr` while
debugging a rejected poll. Compare the values and units against the
controller. To replay offline, add `--record ~/local.json` and run
`python3 lab.py replay ghl ~/local.json`. Recordings contain private
identifiers; keep them local and outside this repository.

Submit only your connector directory in a PR to `main` (unless we agreed on
a contract update in an issue first). Review your work, confirm you can
contribute it under [Apache-2.0](LICENSE), and sign off each commit with
`git commit -s` for the [Developer Certificate of Origin](https://developercertificate.org/).

After merge, AvidAqua handles InSight firmware integration, release testing,
and beta builds for contributors who want to verify the driver on hardware.
