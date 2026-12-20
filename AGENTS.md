# ProfiLux field test (issue #1)

If asked to help with discovery, collect evidence first. No driver or PR yet.

1. Use the latest `main` from AvidAqua/avidaqua-connectors. Ask the owner
   for permission to browse HTTP services on their LAN by mDNS.
2. Run `py lab.py discover` on Windows (`python3 lab.py discover` on
   macOS/Linux). No IP, API, install or controller connection needed.
   Keep the entire sanitized table, including unrecognized patterns. Do
   not assume any service is a controller or connect to discovered hosts.
3. For the optional coexistence test, confirm that other API clients are
   idle. Only for this separate test, ask the owner for a known controller
   IP. With permission, use the README's isolated environment and run
   `lab.py probe <IP> --coexist` once. Do not stop services,
   change settings, retry failures or use an away address.
4. No sensor report is needed for these tests. If requested separately,
   `--report` uses one TCP session. Only fill in types and units that the
   owner verifies in GHL Connect. Never rescale pH by guessing.
5. Give the owner the sanitized output to review for issue #1. Leave out
   commands, IPs, names, serials, screenshots, exceptions and raw logs.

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
