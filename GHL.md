# First contribution: GHL ProfiLux

Support local, read-only water temperature and pH for a ProfiLux 4 or 4.1.
Start with the probes you can verify. Leave dosing, control, history, cloud
access and other equipment out of this PR.

## 1. Check a real connection

Check [GHL's requirements](https://www.aquariumcomputer.com/knowledge-base/ghl-api-overview-access/)
and [API terms and reference](https://www.aquariumcomputer.com/software/ghl-api/).
Enable **read-only** API access on your own controller. From the same local
network, replace the example address below with the controller's IPv4 address:

```sh
python3 lab.py probe 192.168.1.42
```

This sends only `GET SENSOR[0] ACTVALUE` over
[TCP 10002](https://www.aquariumcomputer.com/network-security-by-design-why-ghl-systems-are-not-a-backdoor-risk/).
The lab sends LF and expects an LF or CRLF terminated reply. A numeric
`ACK` verifies that exchange, **not** the sensor type or unit. No driver or
compiler is needed for this step. Use `--port` for a local test server.

If the probe fails, first compare the command in GHL's own test console.
Check that sensor 0 exists, the API is enabled, and the device and network
module firmware support it. Report the observed framing if it differs.
Do not enable write access to troubleshoot a read.

## 2. Implement the connector

Give your coding agent this task (or use it directly):

> Read AGENTS.md, CONTRIBUTING.md and this file. Add connectors/ghl/connector.c
> with entry point bool aa_ghl(aa_poll *poll) and synthetic cases under
> connectors/ghl/cases/. Use only documented GET operations. Ask me for
> missing protocol facts. Do not invent commands, access hardware or publish
> anything without approval. Run python3 lab.py test.

Use the stable controller serial. Determine each configured channel's
type, unit and availability from the controller or documented protocol,
not from its name, index or numeric range. Handle duplicate probe types
and missing probes. A failed read is not zero. Do not substitute a
conductivity reading for salinity.

## 3. Verify before opening the PR

After reviewing the C source, run it locally. Recording is optional:

```sh
python3 lab.py live ghl 192.168.1.42 --record "$HOME/ghl-local.json"
python3 lab.py replay ghl "$HOME/ghl-local.json"
python3 lab.py test
```

Check the displayed values and units against GHL Connect. Repeat after
disconnecting the lab from the network and after restoring connectivity.
Do not disconnect life-support equipment. A recording reflects what the
code did, not proof it was correct. Keep it private. Create small synthetic
test cases with independently checked expected readings instead.

Include the tested model, firmware, observed line endings, supported
channels, and limitations in your [pull request](CONTRIBUTING.md).
This is an independent integration, not endorsed or supported by GHL.
It must not be the only way to monitor or control life-support equipment.
