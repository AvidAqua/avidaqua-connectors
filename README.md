# AvidAqua Connectors

Write a read-only controller connector in C99. Test it on a computer, then
submit the same source for review. No InSight, firmware checkout, cloud
account, or device key is needed.

**Building the first GHL connector?** Start with the [ProfiLux task](GHL.md).
This repository currently includes a connection probe and a fictional
example, not a shipping GHL driver.

## Run the lab

Use macOS or Linux (including WSL) with Python 3.9+ and a C99 compiler
(`cc` or set `CC`). No package installation or live aquarium is needed.

```sh
python3 lab.py test
python3 lab.py replay example connectors/example/cases/online.json
```

The first command compiles every connector, checks the C contract, replays
the expected requests and readings, and tests the real socket path against
a loopback controller. Replay also works with private captures.

## What ships

A connector is [one C file](connectors/example/connector.c) with one entry
point. It requests fields, decodes replies, identifies the controller, and
reports readings. The [host](include/aa_connector.h) supplies the transport.
The initial protocol is deliberately narrow: one local TCP connection,
ASCII GET requests, one line per reply, no credentials and no writes.

The desktop runner is not part of the product. A host compiles
`src/aa_connector.c` and only the reviewed connector source, includes
`include/`, and calls `aa_collect` with its own exchange callback and
snapshot storage. Publish only a successful poll from the expected device.
The host owns discovery, identity verification, time, freshness, alarms and UI.

Native code runs with the caller's permissions. Review it before running
it, even for replay. A merged PR does not install software on any device.
Device integration and release testing are separate AvidAqua decisions.

[Contribution guide](CONTRIBUTING.md) · [Agent instructions](AGENTS.md) · [Apache-2.0](LICENSE)
