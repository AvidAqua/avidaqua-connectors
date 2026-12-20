# ProfiLux field test (issue #1)

If asked to help with discovery, collect evidence first. No driver or PR yet.

1. Use the latest `main`. Confirm permission for a 15-second mDNS browse.
   Ask for the current local addresses of any known controllers and whether
   the owner wants one direct mDNS question per listed controller as well.
2. On Windows run `py lab.py discover --known <IP1> <IP2> --direct` once
   (`python3` on macOS/Linux). Substitute only owner-provided local IPs.
   Omit `--direct` for local comparison only. Without IPs use `py lab.py discover`.
3. Give the full output to the owner for private review, including unknown
   rows and any missing matches. Only the first table is for public issues.
   Do not count direct replies as multicast discoveries.
4. No sensor or coexistence test is needed for discovery. Only run those
   separately if requested, following the README. Do not stop services,
   change settings, retry failures or use an away address.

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
