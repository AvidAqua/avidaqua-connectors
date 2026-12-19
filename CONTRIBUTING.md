# Add a connector

Start from [the example](connectors/example). Create
`connectors/<id>/connector.c` and `connectors/<id>/cases/*.json`.
Use a short lowercase ID matching `[a-z][a-z0-9_]{0,10}`.
Export only `bool aa_<id>(aa_poll *poll)`. No registry or build list to edit.

## One poll

- Use [aa_get](include/aa_connector.h) with the text **after** `GET `.
  Use uppercase letters, digits, spaces, underscores, dots and brackets.
  Start with a letter. Limit: 95 characters, 128 requests per poll.
  Replies contain 1 to 512 printable ASCII bytes. Consume each reply
  before the next request. A null reply fails the poll.
- Call `aa_identify` once with the stable hardware ID (1 to 39 bytes).
  Channel IDs must be unique per controller, stable across renames and
  restarts, and 1 to 31 bytes long. IDs allow ASCII letters, digits,
  underscore, dot and hyphen. Labels are 1 to 31 printable ASCII bytes.
- Call `aa_add` for each of 1 to 32 continuous water readings.
  Use `AA_VALID` for a verified number, `AA_UNAVAILABLE` for a known
  unavailable channel. Return false for a malformed poll. No partial
  snapshot survives a failed call.
- Use canonical units. The initial acceptance limits are 0 to 45 Celsius,
  pH 0 to 14, -1000 to 1000 mV ORP and 0 to 60 ppt salinity.
  These are input checks, not aquarium safety thresholds.
- Use only the public API and standard C parsing functions. Keep helpers
  static and buffers bounded. No mutable globals, heap ownership, external
  I/O or platform dependencies. The harness is not a sandbox.

## Test

Run `python3 lab.py test`. Every connector needs both accepted and rejected
cases. Each [case](connectors/example/cases/online.json) lists the exact
ordered request/reply pairs and expected snapshot. Each reading is
`[channel_id, label, metric, value]`. A null value means unavailable;
`"expect": null` means reject the whole poll. The lab also drops each
reply in turn and checks that the connector fails without crashing or
publishing partial data. Include a late failure,
missing channel, renamed/duplicate probe types and unit edge cases as applicable.

`python3 lab.py live <id> <local IPv4> --port <port>` performs one poll.
Only use a controller you are authorized to read. Optional `--record PATH`
creates a new, private file outside the repository. It contains raw
replies and identifiers. Never commit it, even on a branch.

## Submit

Use a branch or fork and open a pull request against `main`. Only submit
code and fixtures you have the right to contribute under [Apache-2.0](LICENSE).
Do not copy vendor source, manuals, trademarks or private data into fixtures.
Review AI-assisted work yourself. If you can certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/),
sign off each commit with `git commit -s`. The name and email in the
sign-off will be visible in the repository history.

CI checks sign-off and runs the same offline tests with Clang's address
and undefined behavior sanitizers. AvidAqua separately reviews source,
device behavior, resource use and compatibility before any release.
