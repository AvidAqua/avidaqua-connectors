# ProfiLux field test (issue #1)

If asked to help with discovery, collect evidence first. No driver or PR yet.

1. Test blind discovery on the owner's home LAN. Use a fresh copy of `main`.
   Confirm permission to install the WebSocket package and check eligible
   HTTP services, which may include devices other than the controllers.
2. Follow the README's WebSocket setup. Do not supply addresses, names or
   adapter overrides. On Windows run once in the fresh folder:
   `.\.venv\Scripts\python.exe lab.py discover --identify --show-addresses > ghl-discovery.txt`
3. Only **after** the run, compare the compatible device numbers with the
   local address list in the terminal and the owner's previous inventory.
   Give the owner the report file and note matches, misses and extra matches.
   If you cannot verify the addresses, say so. Keep the terminal list local.
4. Leave apps and settings alone. Do not retry, patch the probe, switch to
   `--known` or `--direct`, or run the TCP or coexistence tests.

# Connector work

- Read README.md, include/aa_connector.h and connectors/example first.
  For ProfiLux, read issue #1 or ask the contributor for the verified fields.
- Change only connectors/<id>/connector.c and its cases/*.json. The ID must
  match `[a-z][a-z0-9_]{0,10}`. Export only `bool aa_<id>(aa_poll *poll)`.
- Use original C99. No device SDK, libraries, heap allocation, mutable globals,
  networking, logging, credentials, clocks, retries, writes or UI in the driver.
  Use the supplied poll API (`aa_get`, `aa_identify`, `aa_add`). Replies and
  display names are printable UTF-8; queries and IDs are ASCII. Ask before
  extending the contract.
- Do not guess protocol fields, sensor types or units. If a controller does
  not expose sensor type or unit (as reported for GHL API 1.1 `SENSOR[n]`),
  stop and coordinate on issue #1 before writing or guessing channel mappings.
  Use permitted vendor documentation and synthetic transcripts. Do not upload
  private captures to an AI service.
- Run `python3 lab.py test` locally. It uses only loopback. Never probe a
  network or contact a controller unless its owner explicitly authorizes it.
- Report tested and untested behavior separately. A human must review the
  source and confirm contribution rights before signing off or submitting.
