# AvidAqua Connectors

Read data from an aquarium controller on your local network.
You can build and test a connector without an InSight or a cloud account.

## Have a GHL ProfiLux?

Enable **read-only** [GHL API access](https://www.aquariumcomputer.com/software/ghl-api/).
[Download the ZIP](https://github.com/AvidAqua/avidaqua-connectors/archive/refs/heads/main.zip)
and open a terminal in the extracted folder. On the same network as your
controller, run this with Python 3.9+ and your controller's IP address:

```sh
python3 lab.py probe 192.168.1.42
```

This checks one sensor without a compiler. [Tell us what worked or where you got stuck](https://github.com/AvidAqua/avidaqua-connectors/issues/1).
Please leave out IP addresses and serial numbers.

## Write a connector

Start a branch in a Git clone of this repo. On macOS, Linux or WSL
with a C99 compiler (`cc`), try the offline tests:

```sh
python3 lab.py test
```

The lab builds each connector, replays its test cases and simulates disconnects.

1. Copy [connectors/example](connectors/example) to `connectors/ghl` (or your connector's short ID).
2. In `connector.c`, rename `aa_example` to `aa_ghl`. Replace the example commands
   with documented reads. Use [three functions](include/aa_connector.h): `aa_get` requests a field,
   `aa_identify` sets the stable controller ID, and `aa_add` reports a reading.
3. Replace [the cases](connectors/example/cases) with synthetic requests, replies
   and expected readings. Include success and failure. A null value means
   unavailable; `"expect": null` rejects the entire poll. Run the tests again.

The host handles TCP. The driver parses one-line ASCII GET replies.
No credentials or writes. Never guess a sensor type or unit.

## Check and submit

Review the C code before running it. To test one poll on your controller:

```sh
python3 lab.py live ghl 192.168.1.42
```

Compare the values and units with the controller. To repeat offline, add
`--record ~/local.json` and run `python3 lab.py replay ghl ~/local.json`.
Recordings contain private identifiers. Keep them local and outside the repo.

Submit only your connector directory in a PR to `main`. Review your work,
confirm you can contribute it under [Apache-2.0](LICENSE), and use
`git commit -s` to certify the [Developer Certificate of Origin](https://developercertificate.org/).
AvidAqua handles firmware integration and release testing.
