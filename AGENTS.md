# ProfiLux field test (issue #1)

If asked to help with discovery, collect evidence first. No driver or PR yet.

1. Use the latest `main` from AvidAqua/avidaqua-connectors. Ask the owner
   for the controller's local IPv4 address and permission to run read-only
   checks and one multicast question on their LAN. Never guess the address.
2. With permission, run `py lab.py probe <IP> --report --discover` on Windows
   (`python3` on macOS/Linux). Without multicast permission, omit `--discover`.
   Do not scan other addresses, change settings or collect raw logs.
3. Ask the owner to read the measurement, value and unit from GHL Connect
   under Control > Sensors. Leave uncertain matches as `?`. Do not infer
   types from setpoints, rescale pH or assume a zero means a disconnected probe.
4. If the owner already has an integration, check its source locally with
   permission. Note how it finds the controller, which GETs it uses and
   whether pH scaling comes from a real comparison or a fallback in code.
   Do not copy code, identifiers or private files into the report.
5. Give the owner the sanitized report and short findings to review for
   issue #1. Do not include the command, screenshots or raw device replies.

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
