# ProfiLux field test (issue #1)

If asked to help with discovery, collect evidence first. No driver or PR yet.

1. Use the latest `main` from AvidAqua/avidaqua-connectors. Ask the owner
   for the controller's local IPv4 address and permission to run read-only
   checks and one multicast question on their LAN. Never guess the address.
2. With multicast permission, run `py lab.py probe <IP> --discover` on
   Windows (`python3` on macOS/Linux). This is mDNS only. Keep the multicast
   and direct results separate. Never scan other addresses.
3. For the optional coexistence test, confirm that other API clients are
   idle. With permission, use the README's isolated environment and run
   `--coexist` once. The probe supplies both clients. Do not stop services,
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
