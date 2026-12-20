# ProfiLux field test (issue #1)

If asked to help with discovery, collect evidence first. No driver or PR yet.

1. Use a fresh copy of `main`, not a locally patched probe. Confirm permission
   to install the optional WebSocket package and check the two controllers.
   Reuse the home LAN addresses from the owner's last test, in the same order.
   If unavailable, ask the owner before proceeding. Never use remote addresses.
2. Follow the README's WebSocket setup. On Windows run once:
   `.\.venv\Scripts\python.exe lab.py discover --known <IP1> <IP2> --identify`.
   Replace the placeholders locally. Keep `--known` to limit the WebSocket
   check to those two devices. For mDNS only, omit `--identify`.
3. Give the owner the complete output starting at `### Local HTTP discovery`
   for private review. Include skipped and inconclusive results. Names and
   missing TXT records do not prove device type.
4. Do not change settings, stop apps, retry, run `probe` or use `--coexist`.
   Leave the TCP API alone. Do not publish private output.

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
