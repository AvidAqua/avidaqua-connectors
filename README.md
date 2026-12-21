# AvidAqua Connectors

Local, read-only C connectors for aquarium controllers on your LAN.
You can build and test a connector without an InSight or a cloud account.

This v1 contract covers plain-text TCP `GET` protocols, starting with GHL
ProfiLux 4 and 4.1. Independent open-source project, not endorsed by GHL.
Keep your controller responsible for life support.

## Have a GHL ProfiLux?

[Download the ZIP](https://github.com/AvidAqua/avidaqua-connectors/archive/refs/heads/main.zip)
and extract the whole folder. Open a terminal there. Use Python 3.9+,
no compiler needed. On Windows, use `py` instead of `python3`.

**Discovery needs no IP address or API access.** With permission to browse
the controller's LAN, run:

```sh
python3 lab.py discover
```

This asks for `_http._tcp.local` four times in 15 seconds. The table includes
unknown services. `text` stands for letters and `#` for digits. Counts are
services, not confirmed controllers.

**To compare known controllers**, use their local IPs instead of these examples:

```sh
python3 lab.py discover --known 192.168.1.42 192.168.1.43
```

The probe uses the network adapter for each address and labels them `GHL 1`,
`GHL 2`, etc. in order. It compares each sender with the advertised address.
Keep the detailed section private: it includes service names and hostnames.
Add `--direct` for a separate direct mDNS check of each listed controller.

<details>
<summary>Identify possible ProfiLux controllers without using the TCP API</summary>

No controller address is needed. Get permission to check local HTTP devices,
which may include non-GHL products. On Windows with Python 3.11+:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: websockets==17.4
.\.venv\Scripts\python.exe lab.py discover --identify
```

On macOS or Linux use `python3` instead of `py` and `.venv/bin/python`
instead of `.venv\Scripts\python.exe`.

The probe listens for 15 seconds. It checks devices with no HTTP TXT data
(missing or empty record), port 80 and a private IPv4 address that matches
the sender. Names do not matter. This filter can miss controllers. With
more than eight candidates the probe stops before opening any WebSockets.

The probe opens one WebSocket per candidate. Only after a GHL greeting and
a single client count does it read switch channel 0 once. A match indicates
ProfiLux compatibility, not an exact model. No writes, retries or connections
to the TCP API on port 10002.

For a local cross-check, add `--show-addresses > ghl-discovery.txt`. The
report goes to the file. Only after all checks finish does the terminal
show which address went with each checked device. Keep that list local.
Use `--known` instead only to limit a separate test to specific addresses.

</details>

**For sensor readings**, enable [read-only GHL API access](https://www.aquariumcomputer.com/software/ghl-api/)
(ProfiLux 4 firmware **7.52+** for serial number reads, ESP WiFi firmware
**7141+**; earlier 7.31+ firmware still works for this probe).
Replace the example IP with your controller's LAN address:

```sh
python3 lab.py probe 192.168.1.42 --report
```

On Windows, use `py lab.py probe 192.168.1.42 --report`.

Allow about 30 seconds. The probe asks that IP about its HTTP service
(mDNS), then checks 32 sensor slots in **one TCP session**. Run it when
other API clients are idle. If it stops, don't retry in a loop.

The report includes **readings and setpoints**, firmware when available,
reply framing and error codes. The Name column says only `set` or `empty`
when readable. No IPs, serial numbers or personal names. Review it and
[paste just the report into issue #1](https://github.com/AvidAqua/avidaqua-connectors/issues/1).
Even a partial report helps. Leave out the command (it contains your IP).
Fill in any `?` fields you can verify in GHL Connect.

For just one reading, replace `--report` with `--sensor 0` (or another index).

<details>
<summary>Optional: can WebSocket and TCP read at the same time?</summary>

Only run this with the owner's permission when other API clients are idle.
It opens one local WebSocket (`/ghl-api/` on port 80) and one TCP session
(port 10002). It alternates read-only commands, checks both replies and
closes both connections. It does not retry. A pass covers this short test,
not continuous polling or multiple independent WebSocket clients.

This uses the same Python 3.11+ environment as WebSocket identification.
After the setup above, run on Windows:

```powershell
.\.venv\Scripts\python.exe lab.py probe 192.168.1.42 --coexist
```

</details>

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
