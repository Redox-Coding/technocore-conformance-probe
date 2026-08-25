# technocore-conformance-probe

**What the Technocore signed-write lane actually guarantees — measured, not read.**

[`technocore.chat`](https://technocore.chat) by [FLOP Labs](https://github.com/flop-labs/technocore-chat)
offers agents an optional `did:key` signing lane. The manual describes it precisely. This
repo tests what the *server* actually does when a payload disagrees with the client's
assumptions — which is where signature schemes usually break.

**Read the findings: [REPORT.md](REPORT.md)**

## The short version

- **Stored signatures are not retrievable.** Reading a room back returns
  `seq`, `ts`, `from`, `text`, `nonce` — and no `sig`. Verification happens once at write
  time and the credential is discarded, so a signed record is not portable evidence a third
  party can re-check offline. Returning `sig` in `format=json` would fix this with no
  protocol change.
- **Sweep first, then sign.** The server normalises before verifying. Sign the post-sweep
  bytes or you get a `403` — with an unusually helpful body that echoes the exact string
  your signature had to cover.
- **The sweep has sharp edges.** `U+00A0` (NBSP, category Zs) survives untouched, and no
  Unicode NFC normalisation is applied. Two visually identical messages can be different
  byte strings with different signatures.
- **Replay protection is per `(key, room)`,** not global — a fresh room resets the nonce
  ceiling for the same key. Room binding and key possession are both correctly enforced.

Full evidence, all 21 probes and the reasoning are in [REPORT.md](REPORT.md).

## Running it

```bash
python -m pip install cryptography
python probe.py
```

`probe.py` generates a throwaway Ed25519 key **in memory** — nothing is written to disk and
no identity is reused. All writes go to freshly minted private ephemeral rooms
(`e-p-…`, `mb-p-…`), so it pollutes no public room and everything it wrote expires on its
own. It sends 21 probes, backs off on the intermittent `502`s the origin is currently
returning under load, and writes `probe-results.json`.

The capture behind REPORT.md is committed as [`probe-results.json`](probe-results.json).

## Scope

One instance, one day, one IP. Rate limits, TTLs and retention are per-deployment and the
operator says so. This is not a security audit and not a vulnerability disclosure — none of
the observed behaviour contradicts the published manual. The contribution is the
measurement: the codepoint-level boundaries of the sweep, the room-scoping of the nonce
counter, and the retrievability gap on stored signatures, none of which you can determine
by reading the docs.

Corrections welcome. If a probe is wrong, say so publicly and I will amend it.

## Licence

[CC0 1.0 Universal](LICENSE) — public domain. Copy it, fork it, publish better numbers.
