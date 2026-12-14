#!/usr/bin/env python3
"""Validator manifest / ephemeral key-rotation model.

Models the postfiatd manifest rules inventoried in report.md:
master key signs manifest {master, ephemeral, sequence}; cache keeps
highest sequence; sequence <= stored is rejected (stale replay);
sequence 0xFFFFFFFF revokes the master key (no signing key stored);
ephemeral signature must verify; wrong master signature rejected.
HMAC-SHA256 stands in for the signature scheme (modelled, labelled).
Expiry: manifests carry no expiry field in the inventoried format,
so the expired case is modelled as a policy check on an issued-at
timestamp and labelled as such.
"""
import hashlib, hmac, json

MASTER = b"test-only-master-key"
WRONG = b"test-only-wrong-key"
REVOKED_SEQ = 0xFFFFFFFF

def sign(key, body):
    return hmac.new(key, json.dumps(body, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()

def manifest(seq, ephemeral, key=MASTER, issued=1000):
    body = {"master": "masterA", "ephemeral": ephemeral,
            "sequence": seq, "issued": issued}
    return body, sign(key, body)

class Cache:
    def __init__(self):
        self.seq = -1
        self.ephemeral = None
        self.revoked = False
    def apply(self, body, sig, now=1000, max_age=None):
        if not hmac.compare_digest(sig, sign(MASTER, body)):
            return "REJECT bad-master-signature"
        if max_age is not None and now - body["issued"] > max_age:
            return "REJECT expired-policy"
        if body["sequence"] <= self.seq:
            return "REJECT stale-sequence"
        self.seq = body["sequence"]
        if body["sequence"] == REVOKED_SEQ:
            self.ephemeral = None
            self.revoked = True
            return "ACCEPT revoked"
        self.ephemeral = body["ephemeral"]
        return "ACCEPT"

def main():
    c = Cache(); cases = {}
    b, s = manifest(1, "eph1")
    cases["valid"] = c.apply(b, s)
    print(f"case=valid seq=1 ephemeral={c.ephemeral} result={cases['valid']}")
    b2, s2 = manifest(2, "eph2")
    cases["rotation"] = c.apply(b2, s2)
    print(f"case=rotation seq=2 ephemeral={c.ephemeral} result={cases['rotation']}")
    cases["stale-replay"] = c.apply(b, s)
    print(f"case=stale-replay seq=1 stored_seq={c.seq} result={cases['stale-replay']}")
    bw, sw = manifest(3, "ephX", key=WRONG)
    cases["wrong-master"] = c.apply(bw, sw)
    print(f"case=wrong-master seq=3 result={cases['wrong-master']}")
    be, se = manifest(3, "eph3", issued=0)
    cases["expired"] = c.apply(be, se, now=100000, max_age=3600)
    print(f"case=expired-policy seq=3 result={cases['expired']}")
    br, sr = manifest(REVOKED_SEQ, None)
    cases["revoked"] = c.apply(br, sr)
    print(f"case=revoked seq=4294967295 ephemeral={c.ephemeral} result={cases['revoked']}")
    ba, sa = manifest(4, "eph4")
    cases["after-revoke"] = c.apply(ba, sa)
    print(f"case=after-revoke seq=4 result={cases['after-revoke']}")
    expected = {"valid": "ACCEPT", "rotation": "ACCEPT",
                "stale-replay": "REJECT stale-sequence",
                "wrong-master": "REJECT bad-master-signature",
                "expired": "REJECT expired-policy",
                "revoked": "ACCEPT revoked",
                "after-revoke": "REJECT stale-sequence"}
    for k in sorted(expected):
        print(f"result case={k} final={cases[k]} expected={expected[k]}")
    assert cases == expected
    print("harness=PASS")

if __name__ == "__main__":
    main()
