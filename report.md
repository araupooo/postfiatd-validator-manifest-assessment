# Postfiatd validator manifest and key-rotation assessment

Pinned postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
[source]/[modelled] labels on every claim.

## Inventory [source]

| Element | Evidence |
|---|---|
| Manifest design: master key signs certificate with ephemeral key + sequence | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L44-L49 |
| Rotation: higher sequence supersedes, old ephemeral discarded | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L66-L69 |
| Revocation: sequence 0xFFFFFFFF, no signing key, no further manifests accepted | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L70-L77 |
| Revoked manifest has no signingKey (optional field) | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L90-L97 |
| Stale rejection: sequence <= stored sequence rejected in applyManifest | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/Manifest.cpp#L411 |
| Ephemeral signature verified in Manifest::verify | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/detail/Manifest.cpp#L202-L209 |
| Cache remembers highest sequence per master key | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/misc/Manifest.h#L294 |

No expiry field exists in the inventoried manifest format
(masterKey, optional signingKey, sequence, domain) [source:
Manifest.h#L86-L100]; expiry is therefore a policy-layer concern,
modelled as such in the harness.

## Harness [modelled]

HMAC-SHA256 stands in for the signature scheme; rules modelled are
the inventoried ones: valid ACCEPT, rotation to higher sequence
ACCEPT with new ephemeral stored, stale replay REJECT, wrong master
signature REJECT, expired (policy max-age) REJECT, revocation
sequence 0xFFFFFFFF ACCEPT with ephemeral cleared, any later
manifest REJECT (no higher sequence possible).

## Findings

1. **MEDIUM** [source] Revocation is terminal and irreversible by
   design (0xFFFFFFFF); an accidental or coerced revocation
   permanently removes the validator identity — master-key custody
   is the single point of failure (Manifest.h#L70-L77).
2. **MEDIUM** [source] No manifest expiry: a compromised ephemeral
   key stays valid until a higher-sequence manifest gossips to
   every peer; peers that never receive it keep trusting the old
   key (Manifest.h#L66-L69, format at #L86-L100).
3. **LOW** [modelled] Sequence monotonicity fully blocks replay of
   superseded manifests once the newer one is seen; protection is
   only as strong as gossip propagation speed.

Remediation: monitor manifest sequence per validator, alert on
sequence jumps/revocation gossip, rehearse rotation, keep master
key offline with restrictive access as the design intends.

Claim index: inventory→permalinks above, cases→evidence/harness.log,
digests→evidence/SHA256SUMS verified in CI before regeneration.
