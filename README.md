# FireRule

[![Portfolio Projects](https://img.shields.io/badge/Portfolio-Projects-2088FF?style=flat-square&logo=github&logoColor=white)](https://github.com/users/hanaanmir17/projects/2)
[![CI](https://github.com/hanaanmir17/firerule/actions/workflows/ci.yml/badge.svg)](https://github.com/hanaanmir17/firerule/actions/workflows/ci.yml)

FireRule is a static web app that simulates how a real firewall or router evaluates an **Access Control List (ACL)**. You build an ordered list of permit/deny rules, then test individual packets or a whole batch of packets against them to see exactly which rule fires and why. It also runs static analysis on the rule list itself to catch common ACL authoring mistakes: shadowed rules, redundant rules, and overly permissive rules.

It is built with plain HTML, CSS, and vanilla JavaScript — no framework, no build step. Open `index.html` and it runs, or drop the folder onto GitHub Pages.

## Features

- **Ordered rule builder.** Each rule has an action (permit/deny), protocol (tcp/udp/icmp/any), source, destination, and destination port. Rules can be added, deleted, and reordered with up/down buttons or by dragging the row — order matters, because evaluation is **first-match-wins**, exactly like a real ACL.
- **Correct CIDR matching.** Source/destination fields accept `any`, a bare host address, or a CIDR block (e.g. `10.0.0.0/24`). Containment is checked with real bitwise arithmetic against a computed subnet mask, not string comparison.
- **Single packet tester.** Enter a protocol, source IP, destination IP, and destination port, and see the permit/deny decision, which rule matched (or "implicit deny" if nothing did), and the full text of the matching rule.
- **Batch tester.** Paste multiple packets, one per line (`protocol sourceIp destIp [destPort]`), and get a results table showing the decision and matched rule for every one.
- **Rule quality analysis**, implemented as pure, unit-tested functions:
  - **Shadowed rule detection** — flags a rule that can never fire because an earlier rule's condition space fully covers it *and* the earlier rule has a different action. This is dangerous: the rule's intent is silently overridden.
  - **Redundant rule detection** — flags a rule that's fully covered by an earlier rule with the *same* action. It's dead weight, but harmless.
  - **Overly permissive rule warning** — flags any rule with source = any, destination = any, and port = any, since that's worth a second look regardless of action.

## Worked example

Load "example rule set" in the app, or build this by hand:

| # | Action | Protocol | Source        | Destination | Port |
|---|--------|----------|---------------|-------------|------|
| 1 | permit | tcp      | 10.0.0.0/24   | any         | 443  |
| 2 | permit | tcp      | 10.0.0.0/24   | any         | 80   |
| 3 | permit | icmp     | 10.0.0.0/24   | any         | n/a  |
| 4 | deny   | any      | any           | any         | any  |

This is a typical "permit web traffic from an internal subnet, deny everything else" policy: hosts on `10.0.0.0/24` can make outbound HTTPS/HTTP requests and ping out, and rule 4 is the explicit catch-all deny.

FireRule's analysis panel flags rule 4 as **overly permissive** (source/destination/port all "any") — worth a review, even though in this case it's an intentional, correctly-placed catch-all.

Now test a packet: `tcp, source 10.0.0.42, destination 93.184.216.34, port 443`.

- The evaluator checks rule 1 first: protocol matches (tcp), `10.0.0.42` is inside `10.0.0.0/24`, destination is `any` so it matches, and the port (443) matches. **Rule 1 matches — decision: PERMIT.**
- Change the destination port to `8080` and re-test: rule 1 no longer matches (wrong port), rule 2 doesn't match either (wrong port), rule 3 doesn't match (wrong protocol). Rule 4 (`deny any any any`) catches it. **Decision: DENY, matched rule #4.**
- Change the source to `203.0.113.5` (outside the /24) with port 443: rules 1-3 all fail on source, rule 4 catches it. **Decision: DENY, matched rule #4.**
- If rule 4 were removed entirely and no other rule matched, the result would show **implicit deny** — no configured rule matched, so the traffic is dropped, just like a real ACL's default behavior.

## How to use

1. Open `index.html` in a browser (or serve the folder with any static file server — no backend needed).
2. Add rules with the Rule Builder form, or click "Load example rule set" to start from the scenario above.
3. Reorder rules with the ↑/↓ buttons or by dragging a row — remember, first match wins.
4. Check the "Rule Quality Analysis" panel for shadowed, redundant, or overly permissive rules.
5. Use "Test a Packet" to evaluate one packet at a time, or "Batch Test" to paste many packets (one per line, format: `protocol sourceIp destIp [destPort]`, `icmp` lines omit the port) and see all the decisions in a table.

## Project structure

```
firerule/
├── index.html              UI markup only
├── styles.css               Dark theme styling
├── acl.js                   All matching/evaluation/analysis logic (pure functions)
├── app.js                   DOM wiring: reads acl.js, renders the UI, handles events
├── tests/
│   └── acl.test.js          Node test-runner suite for acl.js
├── package.json
├── .github/workflows/ci.yml Runs the test suite on push/PR
├── LICENSE
└── README.md
```

`acl.js` has no DOM dependencies at all — it exports a plain `ACL` object (as a global in the browser, or via `module.exports` in Node), so the exact same evaluation and analysis logic that runs in the UI is what's covered by the automated tests.

## Running the tests

FireRule's core logic is covered by Node's built-in test runner.

```
npm test
```

This runs `node --test tests/*.test.js` and exercises CIDR containment (including `/32`, `/0`, and overlapping-subnet edge cases), first-match-wins evaluation order, the implicit-deny fallback, shadowed-rule detection, redundant-rule detection, and the overly-permissive-rule warning.

Continuous integration runs the same suite automatically on every push and pull request (see `.github/workflows/ci.yml`).

## Author

Hanaan Mir
