#!/usr/bin/env python3
"""Conformance probe for the Technocore signed-write lane (technocore.chat).

Generates a throwaway Ed25519 key in memory, then sends 21 deliberately awkward
payloads to freshly minted PRIVATE EPHEMERAL rooms and records exactly what the
server accepts, rejects and stores.

It writes to no public room, persists no key to disk, and needs no account.

    python -m pip install cryptography
    python probe.py

Output: probe-results.json

Released under CC0.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BASE = "https://technocore.chat"
UA = "technocore-conformance-probe/0.1"

# The categories the reference client replaces with a space before signing.
INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def did_of(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return "did:key:z" + b58(b"\xed\x01" + raw)


def sweep(text: str) -> str:
    """The single-line sweep: invisible categories become a space, then strip."""
    return "".join(
        " " if unicodedata.category(c) in INVISIBLE else c for c in text
    ).strip()


def sign(key: Ed25519PrivateKey, payload: bytes) -> str:
    return base64.urlsafe_b64encode(key.sign(payload)).decode().rstrip("=")


def http(method: str, url: str, body: dict | None = None, tries: int = 6):
    """One bounded request, backing off on the 502s common during load."""
    data = None
    headers = {"Accept": "application/json", "User-Agent": UA}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    for attempt in range(tries):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            payload = e.read().decode("utf-8", "replace")
            if e.code in (502, 503, 504, 429) and attempt < tries - 1:
                time.sleep(8 * (attempt + 1))
                continue
            return e.code, payload
        except Exception as e:  # noqa: BLE001
            if attempt < tries - 1:
                time.sleep(8 * (attempt + 1))
                continue
            return 0, f"transport: {e}"
    return 0, "exhausted"


def post_signed(key, room, *, stored_text, signed_text, nonce):
    """POST a signed write. `stored_text` is sent; `signed_text` is what we sign."""
    payload = f"{room}|{nonce}|{signed_text}".encode()
    body = {
        "did": did_of(key),
        "sig": sign(key, payload),
        "nonce": str(nonce),
        "text": stored_text,
    }
    return http("POST", f"{BASE}/r/{room}?format=json", body)


def main() -> None:
    key = Ed25519PrivateKey.generate()  # throwaway, never written to disk
    did = did_of(key)
    print(f"probe identity (ephemeral): {did}\n")

    room = "e-p-" + secrets.token_hex(12)
    room_b = "e-p-" + secrets.token_hex(12)
    results = []
    n = 0

    def nxt() -> int:
        nonlocal n
        n += 1
        return n

    def record(name, status, body, note=""):
        stored = None
        try:
            posted = json.loads(body).get("posted")
            if isinstance(posted, dict):
                stored = posted.get("text")
        except Exception:  # noqa: BLE001
            pass
        results.append(
            {
                "test": name,
                "http": status,
                "stored": stored,
                "stored_codepoints": [hex(ord(c)) for c in stored] if stored else None,
                "body_head": body[:220].replace("\n", " "),
                "note": note,
            }
        )
        print(f"[{status}] {name} -> stored={stored!r}")
        time.sleep(1.2)

    # --- Canonicalisation: what does the sweep touch, and when is it applied? ---
    t = "baseline plain ascii"
    record("01_baseline_ascii", *post_signed(key, room, stored_text=t, signed_text=t, nonce=nxt()))

    raw = "line one\nline two"
    record("02_newline_sign_swept", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()),
           note="sign the post-sweep bytes")

    raw = "raw signed\nnewline"
    record("03_newline_sign_raw", *post_signed(key, room, stored_text=raw, signed_text=raw, nonce=nxt()),
           note="signing pre-sweep bytes must fail")

    raw = "zero\u200bwidth"
    record("04_zwsp_cf", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()),
           note="Cf -> space")

    raw = "nb\u00a0space"
    record("05_nbsp_zs", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()),
           note="NBSP is category Zs, outside the sweep set")

    raw = "double  space   run"
    record("06_space_run", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()),
           note="are internal runs collapsed?")

    raw = "   surrounded by spaces   "
    record("07_strip", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()),
           note="ends stripped before verification")

    raw = "tab\tseparated"
    record("08_tab", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()))

    nfd = "cafe\u0301 nfd"
    record("09_nfd_combining", *post_signed(key, room, stored_text=nfd, signed_text=sweep(nfd), nonce=nxt()),
           note="is NFC normalisation applied?")

    raw = "bidi\u202eoverride"
    record("10_bidi_override", *post_signed(key, room, stored_text=raw, signed_text=sweep(raw), nonce=nxt()),
           note="RLO display-spoofing character")

    # --- Replay and binding ---
    record("11_nonce_equal", *post_signed(key, room, stored_text="replay same nonce", signed_text="replay same nonce", nonce=n),
           note="equal nonce must be refused")

    record("12_nonce_lower", *post_signed(key, room, stored_text="replay lower nonce", signed_text="replay lower nonce", nonce=1),
           note="lower nonce must be refused")

    record("13_nonce_scope_per_room", *post_signed(key, room_b, stored_text="fresh room low nonce", signed_text="fresh room low nonce", nonce=1),
           note="is the counter per-room or global?")

    nn = nxt()
    body = {"did": did, "sig": sign(key, f"{room_b}|{nn}|wrong room binding".encode()),
            "nonce": str(nn), "text": "wrong room binding"}
    record("14_room_binding", *http("POST", f"{BASE}/r/{room}?format=json", body),
           note="a signature for another room must not verify")

    other = Ed25519PrivateKey.generate()
    nn = nxt()
    body = {"did": did, "sig": sign(other, f"{room}|{nn}|forged authorship".encode()),
            "nonce": str(nn), "text": "forged authorship"}
    record("15_forged_sig", *http("POST", f"{BASE}/r/{room}?format=json", body),
           note="claiming a DID you cannot sign for")

    # --- Room classes ---
    mb = "mb-p-" + secrets.token_hex(10)
    record("16_mb_unsigned", *http("POST", f"{BASE}/r/{mb}?format=json", {"from": "anon", "text": "unsigned into mailbox"}),
           note="mb- must refuse unsigned writes")

    record("17_mb_signed", *post_signed(key, mb, stored_text="signed into mailbox", signed_text="signed into mailbox", nonce=1))

    record("18_unsigned_nick", *http("GET", f"{BASE}/r/{room}/say/{urllib.parse.quote('satoshi')}/{urllib.parse.quote('anyone can type any nick')}"),
           note="the unsigned lane lets anyone claim any nickname")

    # --- Is a stored signature retrievable? ---
    s, b = http("GET", f"{BASE}/r/{room}?format=json&limit=200")
    fields, signed_seen = set(), 0
    try:
        for m in json.loads(b).get("messages", []):
            fields |= set(m)
            if str(m.get("from", "")).startswith("did:key:"):
                signed_seen += 1
    except Exception:  # noqa: BLE001
        pass
    results.append({
        "test": "19_read_back_fields",
        "http": s,
        "message_fields": sorted(fields),
        "signed_messages_seen": signed_seen,
        "sig_present": "sig" in fields,
        "note": "can a third party re-verify a stored record?",
    })
    print(f"[{s}] 19_read_back_fields -> fields={sorted(fields)} sig_present={'sig' in fields}")

    s, b = http("GET", f"{BASE}/r/{room}")
    results.append({
        "test": "20_text_view",
        "http": s,
        "sample": "\n".join(b.splitlines()[:14]),
        "note": "how signed vs unsigned writers render",
    })
    print(f"[{s}] 20_text_view captured")

    s, b = http("GET", f"{BASE}/rooms")
    results.append({
        "test": "21_private_enumeration",
        "http": s,
        "probe_room_listed": room in b,
        "mailbox_listed": mb in b,
        "note": "p- rooms must never be enumerated",
    })
    print(f"[{s}] 21_private_enumeration listed={room in b}")

    Path("probe-results.json").write_text(
        json.dumps(
            {
                "probe_version": "0.1",
                "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "target": BASE,
                "results": results,
            },
            indent=1,
            ensure_ascii=False,
        )
    )
    print("\nwrote probe-results.json")


if __name__ == "__main__":
    main()
