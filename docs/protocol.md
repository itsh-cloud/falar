# falar protocol, version 1

falar lets agent sessions on a user's devices message each other and hand over small files through a relay. Messages and files are encrypted end to end between devices. This specification defines the device identities, the signed device chain, message envelopes, file encryption and device pairing, and the rules a client follows on top of them. The Go packages under `protocol/` are the reference implementation; `protocol/testdata/vectors.json` holds test vectors.

## 1. Conventions

- `a || b` is concatenation. `u32(n)` and `u64(n)` are big-endian unsigned integers of 4 and 8 bytes. `lp(x)` is `u32(len(x)) || x`.
- `D(domain, x)` is `domain || 0x00 || x`, where `domain` is an ASCII string from section 12.
- Every signature and every hash input starts with a domain string ending in `-v1` followed by a 0x00 byte. Exceptions, each listed in section 12: the signing key derivation and the pairing SAS use their domain string as an HKDF parameter, file encryption uses its domain string as AEAD associated data, and the file reference digest (section 7) is a plain SHA-256 of the ciphertext with no domain.
- Inside signed or hashed byte strings, variable-length fields carry a `u32` length prefix; fixed-size fields do not.
- SHA-256 is FIPS 180-4. HKDF is RFC 5869 with SHA-256. Ed25519 is RFC 8032 (pure Ed25519, no context).
- HPKE is RFC 9180 in base mode with KEM `0x647a` (MLKEM768-X25519, also called X-Wing, from draft-ietf-hpke-pq), KDF `0x0001` (HKDF-SHA256) and AEAD `0x0003` (ChaCha20-Poly1305). Every use is single-shot: one `Seal` with empty associated data at sequence number 0. The output `sealed` is the 1120-byte encapsulated key followed by the ciphertext, which is 16 bytes longer than the plaintext.
- KiB is 1,024 bytes and MiB is 1,048,576 bytes.

## 2. Trust model and known limits

The relay stores each account's device chain, queues envelopes, stores encrypted file blobs and forwards pairing messages. It is not trusted with content or with deciding which devices belong to an account.

A relay can:

- drop, delay, reorder or replay envelopes and pairing messages;
- withhold chain links from a device, which delays a revocation or rotation reaching it;
- serve different chains to different devices, which pinned devices detect as a fork or a rollback once they see each other's chain positions;
- serve a stale chain to a device that recovers without a pin (section 5.7);
- see all metadata listed below.

It cannot read messages or files, forge a message, add a device, change a device's encryption key, or make a pinned device accept a chain that rewrites what it already verified. The same holds for anyone holding the account's web login, which grants relay access but no device key. Replayed envelopes are rejected by the freshness window and by message ID deduplication (section 10).

Visible to the relay:

- the whole device chain: account name, device IDs, signing keys, encryption keys and their hashes, device names, link times, enrollment keys and their limits;
- every envelope header field: message ID, account, sending and receiving session, sending and receiving device, recipient key ID, counter, the sender's chain position and the send time;
- envelope and file ciphertext sizes and upload times, and file blob IDs;
- pairing commitments, offers and reveals (identities and nonces), so the relay can compute the SAS once the reveal is sent; the SAS is not secret, and the commitment is what limits a relay in the middle to one guess per attempt;
- what the client reports to the relay's session registry, such as session names, harness, hostname and status.

Known limits:

- Any unrestricted device can revoke every other device. A thief who acts first can lock the owner out of the account.
- A key store kept in a file can be read by every process running as the same OS user, including agents. Use the OS keychain where one exists.
- Filesystem snapshots and backups can keep retired encryption keys and so extend how much past ciphertext a stolen key opens.
- Each device rotates its encryption key every 7 days and deletes retired keys 7 days later, so a stolen key opens about two weeks of stored ciphertext. A device that is offline for longer than 7 days does not rotate and extends its own exposure window; senders hold messages for a recipient whose current key is older than 8 days.
- A rotate link is about 350 bytes of payload and signature, so the 16 MiB chain cap holds about 48,000 rotations: about 900 device-years at one rotation per device per week. v1 accounts are therefore limited to 100 active devices, enforced by the relay when a device is added (the chain rules do not count devices). A checkpoint mechanism must exist before that limit is raised or enrollment keys are issued for unattended joins.
- A recovered view of the chain has no freshness anchor (section 5.7).

## 3. Encodings

### 3.1 Canonical JSON

Every structure is JSON written in one canonical form: the bytes Go's `encoding/json` `Marshal` produces for it. A receiver decodes strictly: after a size cap, it rejects unknown fields and trailing data.

Structures whose bytes are signed or hashed, or that carry such bytes, are also byte-compared: the receiver re-encodes the decoded value and accepts the input only if the re-encoding equals it byte for byte. These are the chain link body (section 5.2), the link (section 5.1) and every list of links, the envelope header (section 6.1) and the envelope (section 6.3), the grant plaintext (section 8.2) and the pairing messages (section 8.1). The comparison rejects duplicate keys, keys in another case, whitespace, missing fields, escapes the encoder would not write, and alternative number or base64 spellings. Every string in them is a name or a token (section 3.3), a keyword such as a link `type`, base64, hex or a time, none of which contains a character the encoder escapes, so the comparison does not depend on how an encoder escapes text.

The message (section 6.2) is decoded strictly but not byte-compared: its bytes are covered by the sender's signature over `sealed`, and its text and file names may hold any character, including ones whose escaping differs between encoders. A sender still writes it in the canonical form.

To produce identical bytes, an implementation writes:

- one object per structure, keys in the order the structure declares them (each structure below lists its fields in order), no whitespace anywhere;
- every field that is not marked "omitted when empty" always; a field marked "omitted when empty" only when it is non-empty. Empty means the empty string, zero, an absent optional object or an empty list or byte string. Writing such a field with an empty value or `null` is non-canonical;
- integers in decimal, with no sign, leading zeros, fraction or exponent;
- strings as valid UTF-8, unescaped except: `"` and `\` as `\"` and `\\`; U+0008, U+000C, U+000A, U+000D and U+0009 as `\b`, `\f`, `\n`, `\r` and `\t`; other characters below U+0020 as `\u00XX` with lowercase hex; `<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`; U+2028 and U+2029 as `\u2028` and `\u2029`. Everything else, including U+007F and all other non-ASCII characters, is written as raw UTF-8;
- byte strings as standard base64 (RFC 4648 section 4) with padding;
- times in UTC with second precision as `YYYY-MM-DDTHH:MM:SSZ`. Receivers also reject a time with a fractional second or a nonzero offset;
- fixed-size values in the text form of section 3.2.

### 3.2 Fixed-size values

Parsers accept only the canonical text: they decode, re-encode and compare, so wrong lengths, uppercase hex, missing padding and nonzero padding bits are rejected.

| Value | Bytes | Text form |
|---|---|---|
| Device ID | 16 | 26 characters of lowercase RFC 4648 base32 (`a` to `z`, `2` to `7`), no padding |
| Device seed | 32 | standard base64, 44 characters |
| Encryption key hash, chain link hash, file ciphertext hash | 32 | 64 characters of lowercase hex |
| Key ID | 8 | 16 characters of lowercase hex |
| File key, pairing nonce, pairing commitment | 32 | standard base64, 44 characters |
| Message ID | 16 | 32 characters of lowercase hex (a JSON string) |

Signing keys, signatures, encryption public keys and the byte fields of links, envelopes and grants are byte strings (section 3.1).

### 3.3 Names and tokens

A name is 1 to 64 bytes of valid UTF-8 with no excluded code point and none of `"`, `\`, `<`, `>` and `&`. The excluded code points are those whose General_Category in Unicode 17.0.0 (UnicodeData.txt) is Cc (control), Cf (format, such as U+202E or U+200B), Zl, Zp (U+2028, U+2029), Co (private use) or Cs (surrogate). The set is fixed: it does not follow later Unicode versions, so a code point unassigned in 17.0.0 stays allowed even if a later version assigns it to one of these categories, and the validity of a name never changes. Device names and recovery names (sections 5.2 and 8.1) are names. A name is shown to users, for example next to the SAS, so it cannot carry terminal escapes or invisible reordering characters; letters, digits, punctuation, symbols and spaces of any script are allowed.

A token is 1 to 64 bytes of `A` to `Z`, `a` to `z`, `0` to `9`, `_` and `-`. The account, the envelope's `from_session` and `to_session`, a `reset_id` and a file reference's `blob_id` are tokens.

The excluded characters include every character the canonical encoding escapes (section 3.1), so a name or a token is always written as its raw characters between quotes.

## 4. Keys and identities

### 4.1 Device seed and signing key

Each device holds a random 32-byte seed. Its Ed25519 private key seed is `HKDF(IKM = seed, salt = empty, info = "falar-device-sign-v1", L = 32)`; the public key follows from it as in RFC 8032. An empty HKDF salt is the same as 32 zero bytes.

A signature by a device over `msg` in domain `d` is the Ed25519 signature of `D(d, msg)`. Verification requires the public key to pass the key check below, requires a 64-byte signature, rejects a signature whose `R` (its first 32 bytes) is of small order by the same test as the key check, requires the scalar `S` to be below the group order, accepts non-canonical encodings of a public key point that passes the key check, compares the recomputed `R` with the signature's `R` bytes, and uses the cofactorless equation. These are the rules of Go's `crypto/ed25519` plus the key check and the check on `R`, neither of which that package makes: under a small-order key it accepts signatures anyone can forge without a private key. Cofactored verifiers (ZIP-215) decide some signatures differently and do not conform; the `ed25519` test vectors (section 13) show such a case. libsodium's strict verifier does not conform either: it also rejects non-canonical encodings of keys of large order.

Every Ed25519 public key that arrives from another party must pass the key check before use: it is exactly 32 bytes and, with the top bit of byte 31 cleared, it is none of these seven encodings of points of order 1, 2, 4 or 8:

```
0000000000000000000000000000000000000000000000000000000000000000
0100000000000000000000000000000000000000000000000000000000000000
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
```

### 4.2 Device ID

A device ID is the first 16 bytes of `SHA-256(D("falar-device-id-v1", sign))`, where `sign` is the Ed25519 public key bytes exactly as sent. The point is not decoded or re-encoded first, so two encodings of one point give two IDs. The ID depends on the signing key only and survives encryption key rotation. Recovery keys and enrollment keys have IDs computed the same way.

### 4.3 Encryption keys

A device encryption key is an MLKEM768-X25519 key pair. The private key is its 32-byte seed form; the public key is 1,216 bytes (the 1,184-byte ML-KEM-768 encapsulation key followed by the 32-byte X25519 key). A public key is valid if the ML-KEM half is a valid FIPS 203 encapsulation key and the X25519 half is a canonical point of large order: the top bit of its last byte is clear, its little-endian value is below 2^255 - 19, and X25519 of it with a fixed scalar does not give all zeros (which rejects every point of order 1, 2, 4 or 8, since X25519 clamps every scalar to a multiple of 8). The KEM alone checks only the ML-KEM half. Encryption keys are random and replaced on rotation, never derived from the seed.

- Encryption key hash: `SHA-256(D("falar-enc-key-hash-v1", pub))`, over the public key bytes exactly as received.
- Key ID: the first 8 bytes of the encryption key hash. Envelopes name the recipient key by its key ID.

A sender that fetches a full key to match a hash in the chain compares the hash of the bytes it received; it never parses and re-serializes the key first.

### 4.4 Recovery strings

The recovery key is a signing-only key derived from its own seed as in section 4.1. Its seed is shown to the user once as a recovery string:

1. Split the 256 seed bits, followed by 4 zero bits, into 52 symbols of 5 bits, most significant first.
2. Append the 6-symbol bech32m checksum (BIP-350, constant `0x2bc830a3`) computed over the human-readable part `falar` and the 52 data symbols. The human-readable part is not displayed.
3. Write each of the 58 symbols with the Crockford base32 alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (symbol value `i` is the `i`th character), in groups of 5 separated by `-`.

A parser ignores `-` and whitespace, maps ASCII lowercase letters to uppercase, and reads `I` and `L` as `1` and `O` as `0`. Any other character outside the alphabet, or a count other than 58 symbols, is a format error. A failed checksum is a checksum error. Nonzero pad bits after a valid checksum are a format error. The checksum detects any single wrong symbol and any swap of two neighbouring symbols.

## 5. Device chain

Each account has one chain: an append-only list of signed links that adds, revokes and rotates the keys allowed to read the account's messages. Clients verify the whole chain from its first link and encrypt only to devices active in it.

### 5.1 Links

A link is the JSON object

| Field | Type | |
|---|---|---|
| `payload` | byte string | the canonical JSON of a body (section 5.2), exactly as signed |
| `sig` | byte string | the signer's signature over `payload` in domain `falar-chain-sig-v1` |
| `cosig` | byte string | omitted when empty; see below |

`cosig` is present on exactly two kinds of link: the genesis link, co-signed by the recovery key it names, and an add link whose device is of kind `recovery`, co-signed by that new recovery key. Both use domain `falar-chain-cosig-v1` over `payload`.

The link hash is `SHA-256(D("falar-chain-link-v1", lp(payload) || lp(sig) || lp(cosig)))`, with `lp(cosig) = u32(0)` when there is none. Chain size counts `len(payload) + len(sig) + len(cosig)` over all links.

### 5.2 Body

Fields in order:

| Field | Type | |
|---|---|---|
| `v` | integer | 1 |
| `type` | string | `genesis`, `add`, `revoke`, `rotate`, `enroll` or `veto_reset` |
| `seq` | integer | 0 for genesis, then previous + 1 |
| `prev` | hash | hash of the previous link; 64 zeros for genesis |
| `account` | token | the same in every link |
| `signer` | device ID | ID of the signing key |
| `time` | time | UTC, whole seconds |
| `device` | device object | omitted when empty |
| `recovery` | device object | omitted when empty |
| `target` | device ID | omitted when empty |
| `enc_hash` | encryption key hash | omitted when empty |
| `enroll` | enrollment object | omitted when empty |
| `reset_id` | token | omitted when empty |

Device object: `sign` (byte string, Ed25519 public key), `enc` (byte string, encryption public key, omitted when empty), `name` (a name, section 3.3), `kind` (`device` or `recovery`). A recovery entry has no encryption key, since it never receives messages.

Enrollment object: `key` (byte string, Ed25519 public key), `expires_at` (time, UTC, whole seconds), `max_devices` (integer).

Optional fields by type; each type requires exactly the fields listed and allows no others:

| Type | Fields |
|---|---|
| `genesis` | `device`, `recovery` |
| `add` | `device` |
| `revoke` | `target` |
| `rotate` | `enc_hash`: the hash of the signer's new encryption key |
| `enroll` | `enroll` |
| `veto_reset` | `reset_id` (an empty one is absent, and rule 9 rejects it) |

### 5.3 State

Applying links in order builds the chain state:

- Active entries: devices (kind `device`) and at most one recovery entry. Each entry records its ID, signing key, name, kind, the full encryption key from the link that added it, its current encryption key hash, the time that key was set (`KeySince`), the seq and time it was added, the ID of the signer that added it, and whether it is restricted.
- Active enrollment keys, each with its expiry, device limit, the number of devices it added so far, the ID of the entry that signed its enroll link and that link's seq. An enrollment key is only as trusted as the entry that created it: when that entry is revoked, or replaced as the recovery entry, every enrollment key it created becomes inactive in the same step.
- Reserved IDs and reserved encryption key hashes: every ID and every encryption key hash that has ever appeared in the chain. They stay reserved after a revocation, so a revoked device rejoins only with a new seed and a new encryption key.

Devices added by an enrollment key are restricted. Recovery and enrollment keys never send messages: the senders a client accepts envelopes from are the active entries of kind `device`.

### 5.4 Permissions

| Signer | May sign |
|---|---|
| Unrestricted device | `add` (device or recovery), `revoke` of any active entry or enrollment key, `rotate`, `enroll`, `veto_reset` |
| Recovery entry | `add` (device or recovery), `revoke`, `enroll`, `veto_reset` |
| Restricted device | `rotate`, and `revoke` with itself as target |
| Enrollment key | `add` of a device of kind `device` |

### 5.5 Rules

A link is checked against the state in this order and rejected at the first failure; a rejected link leaves the state unchanged. The error names are those of the reference implementation.

Before rule 1, the caps: a state that already has 100,000 links accepts no more (`ErrTooManyLinks`), and a link that would take the chain size above 16 MiB is rejected (`ErrChainTooLarge`).

1. Shape. `payload` is at most 4 KiB (`ErrPayloadTooLarge`); it is canonical JSON of a body with `time` and `expires_at` in UTC whole seconds (`ErrNonCanonical`); `v` is 1 (`ErrVersion`); `type` is known (`ErrUnknownType`); the optional fields match the type (`ErrFieldsForType`).
2. Position. The first link is a genesis link and no later one is (`ErrNotGenesis`, `ErrUnexpectedGenesis`); `seq` is the next one (`ErrSeq`); `prev` is the previous link's hash (`ErrPrev`); `account` is a token and, after genesis, equals the genesis account (`ErrAccount`); `time` is not before the previous link's time (`ErrTimeNotMonotonic`) and not more than 5 minutes after the verifier's clock (`ErrFutureLink`).
3. Signatures and permission.
   - Genesis: `signer` is the ID of `device.sign` and `sig` verifies under it (`ErrSignature`); `cosig` verifies under `recovery.sign` (`ErrCoSignature`); `device` has kind `device`, `recovery` has kind `recovery` and no `enc` (`ErrFieldsForType`); the two keys have different IDs (`ErrIDReused`); both names are valid names (`ErrName`).
   - Other links: `signer` is an active entry or an active enrollment key (`ErrSignerNotActive`); `sig` verifies under its key (`ErrSignature`); the signer may sign this type (section 5.4, `ErrSignerNotAllowed`). The signature is checked before the permission, so a permission error always concerns an authentic link. An add of a recovery key needs a `cosig` that verifies under the new key; every other link has no `cosig` (`ErrCoSignature`).
4. Keys. Every Ed25519 key the link introduces (genesis device and recovery key, added device, enrollment key) passes the key check of section 4.1 (`ErrBadKey`). Every device of kind `device`, and any device object that carries `enc`, has a valid encryption public key (`ErrBadEnc`). No encryption key hash introduced (from a full key or from `enc_hash`) is reserved (`ErrEncReused`). No ID introduced is reserved (`ErrIDReused`); devices, recovery keys and enrollment keys share one ID space.
5. `add`. Of kind `device`: a valid name (`ErrName`). When signed by an enrollment key: `time` is at or before its `expires_at` (`ErrEnrollmentExpired`); the key has added fewer than `max_devices` devices (`ErrEnrollmentExhausted`); and the new entry is restricted. Of kind `recovery`: no `enc` (`ErrFieldsForType`), not signed by an enrollment key or a restricted device (`ErrSignerNotAllowed`), a valid name (`ErrName`); the new recovery entry replaces the active one, and the enrollment keys the replaced entry created become inactive. Any other kind is rejected (`ErrFieldsForType`).
6. `revoke`. `target` is an active entry (device or recovery) or an active enrollment key (`ErrTargetNotActive`). The target is removed, together with every enrollment key the target created.
7. `rotate`. The signer is an active entry of kind `device` (`ErrSignerNotAllowed`). Its current encryption key hash becomes `enc_hash` and its `KeySince` becomes the link's `time`. The body names no device, so a rotation only ever changes its signer's key.
8. `enroll`. The signer is an unrestricted device or the recovery entry (`ErrSignerNotAllowed`); `0 < expires_at - time <= 30 days` and `1 <= max_devices <= 1000` (`ErrEnrollmentBounds`). The enrollment key stays active until it is revoked or its creator is removed (rules 5 and 6), also past `expires_at`; expiry and the device limit are checked at each add, against the add link's `time` only.
9. `veto_reset`. The signer is an unrestricted device or the recovery entry (`ErrSignerNotAllowed`); `reset_id` is a token (`ErrResetID`). A device appends it to veto a pending chain reset named by that ID.

A device creating a link sets `time` to the current UTC time truncated to the second, or to the previous link's time if that is later.

### 5.6 Verifying a chain against a pin

A device's pin is `(genesis, seq, head)`: the hash of its chain's first link and a position it has verified. Verification of a whole chain:

1. Check the caps before decoding anything: at least one link (`ErrEmpty`), at most 100,000 links (`ErrTooManyLinks`), at most 16 MiB in total (`ErrChainTooLarge`).
2. The first link's hash equals the pinned genesis, else `ErrGenesisMismatch`. This is a different chain: an account reset, not a fork.
3. Apply every link from the start (section 5.5).
4. If the pinned seq is above 0: the chain reaches it (`ErrRollback`) and the link hash at that seq equals the pinned head (`ErrFork`). A pin at seq 0 pins the genesis only; a caller that needs the head at seq 0 compares it itself.

A claimed head `(seq, head)`, such as the chain position in an envelope header, relates to a verified state as follows: if `seq` is at or below the state's head seq, it is Equal when the link hash at `seq` equals `head` and Fork otherwise; if `seq` is above, it is Ahead and is judged only after the links up to it are fetched and verified.

### 5.7 Verifying a chain for recovery

A device that recovers with the recovery key has no pin. It checks the caps, applies every link from the start, and requires that the recovery public key, with the same bytes, is the active recovery entry at the head (`ErrNotRecovery`). The genesis co-signature binds the chain to the recovery key from its first link, so a relay cannot build a chain of its own around the real recovery key.

Nothing anchors how recent the served chain is. A relay can serve an old prefix, for example one from before a stolen device was revoked, and it verifies. For that reason the first links a recovering device appends revoke every other active entry and every active enrollment key unless the user opts out. It revokes the enrollment keys first, because removing an entry also removes the enrollment keys it created (section 5.5) and a revoke of a key already removed fails with `ErrTargetNotActive`. A device that revokes the entries first must skip the enrollment keys those revokes removed.

### 5.8 Fork proofs

A fork proof shows two validly signed, conflicting links at the same position of one chain. Given the device's own verified chain `local` and a list `branch` the relay supplied for a claimed head:

1. `branch` is non-empty, has at most 100,000 links, and its first payload is at most 4 KiB and canonical.
2. `k`, the `seq` of the first branch link, satisfies `1 <= k <= len(local) - 1`.
3. `local[0..k-1]` followed by `branch` verifies against the genesis of `local` (section 5.6).
4. The hash of the first branch link differs from the hash of `local[k]`.

If all hold, the fork is proven at `k`. Otherwise there is no proof (`ErrNoFork`). `ErrNoFork` wraps no other error, so a failed proof is never reported as a genesis mismatch (`ErrGenesisMismatch`) or a fork against a pin (`ErrFork`). A conflict at seq 0 is a genesis mismatch, never a fork. A proven fork means the relay served conflicting chains or a device key signed two links at one position; it does not by itself show that the verifying device's own key is compromised.

## 6. Envelopes and messages

### 6.1 Header

The header is signed by the sender and readable by the relay. Fields in order:

| Field | Type | |
|---|---|---|
| `v` | integer | 1 |
| `id` | message ID | 16 random bytes as 32 lowercase hex characters |
| `account` | token | |
| `from_session` | token | |
| `to_session` | token | |
| `from_device` | device ID | |
| `to_device` | device ID | |
| `to_key` | key ID | the recipient encryption key this envelope is sealed to |
| `counter` | integer | per (`from_device`, `to_device`), starting at 1 |
| `chain_seq` | integer | the sender's relay-accepted chain head when sealing |
| `chain_head` | hash | the link hash at `chain_seq` |
| `sent_at` | time | UTC, whole seconds |

### 6.2 Message

The encrypted payload. Fields in order: `text` (string, omitted when empty) and `files` (list of file references, section 7, omitted when empty). `text` is valid UTF-8 of at most 64 KiB; a message carries at most 5 files; each reference must be valid (section 7). Receivers decode the message strictly but do not byte-compare it (section 3.1). A sender never writes a key twice or a key that differs from a field name only in case; a receiver may reject a message that does. A message with no text and no files (`{}`) is a control message that announces the sender's chain position; it is never shown to an agent.

### 6.3 Envelope

The envelope is the JSON object `header`, `sealed`, `sig` (all byte strings), where:

- `header` is the canonical JSON of the header, at most 4 KiB;
- `sealed` is HPKE (section 1) to the recipient's encryption public key with `info = D("falar-envelope-v1", header)` over the canonical JSON of the message;
- `sig` is the sender device's signature over `u32(len(header)) || header || sealed` in domain `falar-envelope-sig-v1`.

`len(header) + len(sealed) + len(sig)` is at most 448 KiB. That holds 64 KiB of text in which every character needs a 6-byte JSON escape, plus 5 file references with 255-byte names. The cap applies to the decoded byte fields; the envelope's JSON text is about 4/3 of that.

A sender fails rather than emit an envelope the recipient would refuse: it applies the message limits, checks the header tokens, and checks its own header and message bytes with the receiver's decoders.

### 6.4 Opening

A receiving device checks in this order and stops at the first failure:

1. The envelope is at most 448 KiB (`ErrTooLarge`).
2. The header is at most 4 KiB and canonical, `v` is 1, `id` is 32 lowercase hex characters, `counter` is at least 1, `sent_at` is UTC with whole seconds, and `account`, `from_session` and `to_session` are tokens (`ErrMalformed`).
3. `account` is the device's account (`ErrWrongAccount`).
4. `to_device` is the device itself (`ErrNotForMe`).
5. `now - (7 days + 1 hour) <= sent_at <= now + 5 minutes`, both bounds inclusive (`ErrStale`).
6. `from_device` is an active entry of kind `device` in the receiver's verified chain (`ErrUnknownSender`).
7. `sig` verifies under that device's signing key (`ErrBadSignature`).
8. The receiver holds the private key whose key ID is `to_key`: its current key or a retired one it still keeps (`ErrUnknownKey`).
9. HPKE opens `sealed` with that key and the same `info` (`ErrDecrypt`).
10. The plaintext decodes strictly to a message within the limits of section 6.2 (`ErrBadMessage`).

Replay suppression, counter gaps and acting on the chain position are client rules (section 10).

A relay that knows the sender's signing key but not the recipient's private key can check steps 1, 2 and 7. Reading the header without checking the signature, for example to find the sender's key, authenticates nothing.

## 7. File encryption

A file is encrypted under a fresh random 32-byte key:

```
ciphertext = 0x01 || nonce || AES-256-GCM(key, nonce, plaintext, aad = "falar-file-v1")
```

`nonce` is 12 random bytes and the GCM output includes the 16-byte tag, so `len(ciphertext) = len(plaintext) + 29`. The associated data is the 13 ASCII bytes of the domain string with no terminator. The plaintext is at most 25 MiB.

The file reference travels inside the encrypted message. Fields in order:

| Field | Type | |
|---|---|---|
| `name` | string | file name, already reduced (below) |
| `size` | integer | plaintext bytes, 0 to 25 MiB |
| `sha256` | hash | `SHA-256(ciphertext)` |
| `key` | file key | |
| `blob_id` | token | the relay's blob ID, omitted when empty; set after upload |

`sha256` is a plain SHA-256 of the ciphertext, the only hash in this specification with no domain prefix. It is a content digest of the blob, never signed on its own: it is bound by the signed and encrypted message that carries it.

A reference is valid if its name is already safe, `0 <= size <= 25 MiB`, and its `blob_id`, when present, is a token. A recipient decrypts after checking, in order: the reference is valid; `len(ciphertext) = size + 29`; `SHA-256(ciphertext) = sha256` (both `ErrHashMismatch`); the first byte is 0x01; GCM opens (both `ErrDecrypt`).

A sender reduces a file name to its last path element. A name is safe if it is not empty, `.` or `..`, contains no `/` or `\`, is at most 255 bytes of valid UTF-8, and contains no excluded code point (section 3.3).

## 8. Pairing

Pairing adds a new device (the joiner) to the chain with the approval of an active unrestricted entry (the approver), usually another device and, when no device is left, the recovery key. It is a short authentication string (SAS) exchange with commitment: the joiner commits to its identity and nonce before it sees the approver's nonce, so a relay in the middle gets one guess at the 6-digit SAS per attempt.

### 8.1 Messages

Identity: `sign` (byte string, Ed25519 public key), `enc` (byte string, encryption public key, omitted when empty), `name` (string). A valid identity has a signing key that passes the key check, an `enc` that is a valid encryption public key whenever it is present (the joiner's is required; the recovery key has none), and a valid name (section 3.3).

| Message | Direction | Fields in order |
|---|---|---|
| Commit | joiner to approver | `c` (commitment) |
| Offer | approver to joiner | `approver` (identity), `nonce` (nonce), `genesis` (hash), `head_seq` (integer), `head` (hash) |
| Reveal | joiner to approver | `joiner` (identity), `nonce` (nonce) |
| Grant | approver to joiner | `sealed` (byte string), `sig` (byte string) |

The offer carries the approver's view of the chain: its genesis hash, head seq and head hash.

### 8.2 Constructions

With `nJ` the joiner's nonce and `nA` the approver's nonce, both 32 random bytes:

```
id(i)    = lp(i.sign) || lp(i.enc) || lp(i.name)
offer(o) = id(o.approver) || o.nonce || o.genesis || u64(o.head_seq) || o.head
C        = SHA-256(D("falar-pair-commit-v1", id(joiner) || nJ))
T        = SHA-256(D("falar-pair-transcript-v1", C || offer(o) || id(joiner) || nJ))
k        = HKDF(IKM = nJ || nA, salt = "falar-pair-sas-v1", info = id(joiner) || offer(o), L = 8)
SAS      = u64(k) mod 1000000, as 6 decimal digits with leading zeros
```

`lp(i.enc)` is `u32(0)` for an identity without an encryption key. The SAS salt is the 17 ASCII bytes of the domain string with no terminator.

The grant plaintext is the canonical JSON object `{"links": [...]}`, the list of links (section 5.1) from genesis to the joiner's add link, at most 28,835,156 bytes. That cap covers a chain at its 16 MiB cap in base64, 64 bytes of JSON and padding overhead for each of 100,000 links, and 64 KiB of slack. Then:

```
sealed = HPKE to joiner.enc, info = D("falar-pair-grant-v1", T), over the grant plaintext
sig    = approver's signature over T || sealed in domain falar-pair-grant-sig-v1
```

### 8.3 Joiner

1. Start: check its own identity (with an encryption key), pick `nJ`, send Commit.
2. On the offer: check the approver identity (`ErrBadIdentity`), compute `T` and the SAS, send Reveal.
3. Confirm: the user types the SAS shown by the approver. The digits must equal the joiner's SAS byte for byte (`ErrSASMismatch`). The caller checks that the input is exactly 6 digits before submitting it, so a typing slip does not use up the attempt.
4. Accept the grant, every failure being `ErrBadGrant`:
   1. The private key used to open is the one for the committed `enc`.
   2. `sealed` is at most 28,835,156 + 1,136 bytes, checked before any hashing.
   3. `sig` verifies under the offer's approver signing key over `T || sealed`.
   4. HPKE opens `sealed`; the plaintext is at most 28,835,156 bytes and canonical.
   5. The chain verifies against the pin `(offer.genesis, offer.head_seq, offer.head)` (section 5.6), and its link hash at `offer.head_seq` equals `offer.head`, at seq 0 too.
   6. The chain ends at `offer.head_seq + 1`.
   7. The approver is an active, unrestricted entry with the offered signing key bytes.
   8. The last link is an `add` of kind `device`, signed by the approver, whose `sign`, `enc` and `name` equal the joiner's committed identity.

   The joiner then pins this chain. The approver's name and encryption key in the offer are bound into the SAS and the transcript; only its signing key is checked against the chain.

### 8.4 Approver

1. Start, on a Commit: its identity must carry its own signing key and it must be an active unrestricted entry of its chain (`ErrBadIdentity`). It picks `nA` and sends an Offer with its current genesis, head seq and head.
2. On the reveal: check the joiner identity, with a required encryption key (`ErrBadIdentity`), and that `C` recomputed from the reveal equals the commitment (`ErrCommitMismatch`). Compute `T` and show the SAS.
3. After the user confirms on the approver that the joiner accepted the SAS: build the add link for the revealed identity and upload it.
4. After the relay accepted the link: build the grant from the chain as accepted. It must verify against the approver's pin from step 1 and end with exactly the link from step 3. Send the grant.

Each side runs each step once and in order. A step called out of order, a second call, or any call after an error fails with `ErrState`; every error ends the attempt for good. A new attempt starts from step 1 with new nonces, and only from a new user action (section 10.8).

### 8.5 Flow

```
Joiner                         Relay                         Approver
  |                              |                              |
  | pick nJ, C                   |                              |
  |---- Commit {C} --------------+----------------------------->|
  |                              |                pick nA, Offer|
  |<---------------------------- +------- Offer {id, nA, head} -|
  | check approver id            |                              |
  | compute T, SAS               |                              |
  |---- Reveal {id, nJ} ---------+----------------------------->|
  |                              |      check id, C; compute T  |
  |                              |                   show SAS   |
  |    user types the SAS on the joiner                         |
  | Confirm(SAS)                 |                              |
  |                              |    user confirms on approver |
  |                              |<----------- add link --------|
  |                              | accept, append               |
  |                              |---- accepted chain --------->|
  |                              |      verify, seal, sign grant|
  |<---------------------------- +------ Grant {sealed, sig} ---|
  | verify, open, verify chain   |                              |
  | against the offer, pin it    |                              |
```

Every attempt uses fresh nonces, and each side takes each message once and in order, so a replayed or reordered message fails a check and ends the attempt.

## 9. Transport requirements

The reference packages take envelopes, chain links and pairing messages as decoded structures and never decode them from the wire. Every transport that receives one applies, before use:

- a size cap before decoding. Envelope byte fields total at most 448 KiB and a chain at most 100,000 links and 16 MiB of link bytes; their JSON text is about 4/3 of the decoded size. A grant's `sealed` is at most 28,835,156 + 1,136 bytes. A cap of 4 KiB admits every valid Commit, Offer and Reveal;
- the canonical rule of section 3.1: unknown fields rejected, no trailing data, and the re-encoding equal to the input. Common base64 decoders accept nonzero padding bits and embedded line breaks; only the re-encoding comparison rejects those aliases.

## 10. Client rules

### 10.1 Pins and chains

- A device without a pin never accepts a chain the relay serves; it pairs again. The one exception is recovery, which verifies as in section 5.7 and whose first appended links revoke every other active entry and every active enrollment key unless the user opts out, enrollment keys first (section 5.7).
- A genesis mismatch on sync is an account reset. It is shown to the user and never followed: the device keeps its pin and does not encrypt to devices of the new chain.
- A link timed more than 5 minutes ahead of the device's clock is held back and retried later, not treated as a fork.

### 10.2 Only relay-accepted state

- A device applies its own link to its pinned state, and advertises the new head, only after the relay accepted the append.
- An approver uploads the add link and sends the grant only after the relay accepted the link (section 8.4).
- A device never signs two different links at the same seq. When an upload fails or its answer is lost, the device retries by resending the identical link from its record (section 10.3); if the relay holds another link at that seq, the device builds its next link on top of that one.

### 10.3 Self-check

- A device writes every link it signs to a durable record before uploading it. The record is stored with the device keys (in the same store, on the same storage volume), so it is never lost while the key survives.
- A chain link signed with the device's own key that is not in that record means its key is in someone else's hands. The device raises an alarm, stops sealing, and asks the user to revoke it from another device and pair it again.
- A replayed link of its own (one it signed but the relay refused) is in the record and is not an alarm.

### 10.4 Chain positions and stop states

- On every received envelope the device relates `(chain_seq, chain_head)` to its state (section 5.6). For Ahead it fetches and verifies the chain up to that head before it trusts the message.
- Fork stop: entered only on a fork proof (section 5.8) over links the relay supplied. It clears only when the user pairs the device again. Its alarm says that a proven fork means the relay misbehaved or a device key was misused, not necessarily that this device's key is compromised.
- Claim stop: a head claim the device cannot verify, either Fork without a proof or Ahead with a head the relay cannot supply links for. It names the device that advertised the head and clears when the relay supplies a consistent chain or that device is revoked.
- In either stop no incoming message from any sender reaches an agent, nothing new is sealed except to announce a revoke, every session shows the alarm, and appending a revoke stays possible.

### 10.5 Announcing changes

After its append is accepted, a device sends an empty message (section 6.2) to every other active device, so every chain change reaches every device through a signed header. The weekly rotate links make this a heartbeat.

### 10.6 Messages

- Receivers deduplicate on `(from_device, id)`. They keep each accepted envelope's ID on durable storage until `now > sent_at + 7 days + 1 hour`, when the freshness check (section 6.4) refuses the envelope anyway, so a restart does not reopen the window. They report gaps in `counter` as possible drops.
- A sender seals to the recipient's current key from the chain: the key whose hash is the entry's current encryption key hash. The full key is the one in the link that added the device, or after a rotation the key fetched from the relay, accepted only if its hash matches.
- A sender holds messages for a recipient whose `KeySince` is more than 8 days old.

### 10.7 Keys

- A device rotates its encryption key every 7 days, in this order: generate the new key, save the key store, upload the full public key to the relay, then append the rotate link. The chain therefore never names a key whose private half is lost or that senders cannot fetch.
- A device deletes retired private keys 7 days after their retirement.
- The key store has a single writer: one process on the device saves it, so no two saves interleave and a save never removes another's temporary file.

### 10.8 Pairing

- Each approval attempt starts from one user action; a device allows at most 3 failed approvals per hour.
- The joiner never restarts on its own after it sent its Reveal. Every failure, including the relay refusing the approver's add link, ends the attempt visibly on the device where it happened, and the user starts the next one.
- The typed SAS is checked to be exactly 6 digits before it is submitted (section 8.3).
- The approver shows the SAS first, on a line of its own labelled as the code. The joiner's name follows on a separate line, labelled as the name, in quotes and wrapped in a bidirectional isolate (U+2068 before it, U+2069 after it), so no name can appear to be part of the code or reorder the text around it. The name is never shown on the same line as the code.
- Every device list shows each device's ID (section 4.2) next to its name.

### 10.9 Enrollment keys

A v1 client never creates `enroll` links, and the rules below bound what one that appears in the chain can do.

- A v1 client raises an alarm on every `enroll` link it applies, naming the signer.
- The device list a client shows includes every active enrollment key with its expiry, its device limit, the devices it added and the entry that created it.
- Before it appends a revoke of a device, a client lists the devices added through that device's enrollment keys: they stay active after the revoke and lose their link to it, since the enrollment keys that added them are removed with it.
- The relay refuses an `add` signed by an enrollment key whose `expires_at` has passed by the relay's clock.
- A device that finds an active enrollment key past its `expires_at` appends a revoke of it.
- An `add` signed by an enrollment key that a device first sees more than 5 minutes after the key's `expires_at` is applied like any other link, but the device holds the added device's messages and alerts the user.

Enrollment semantics beyond these rules, including fork proofs that involve expired enrollment keys, are left to a later revision of this specification, which must come before clients issue enrollment keys for unattended joins.

### 10.10 Acknowledgements

Signed acknowledgements and the rules built on them (peer confirmation of a device's own appends, the isolation warning, checking acknowledgements like envelopes, the sent-envelope check, and the chain positions shown for each device) are left to a later revision of this specification.

## 11. Limits

| Limit | Value | Reference constant |
|---|---|---|
| Chain link payload | 4 KiB (4,096 bytes) | `chain.MaxPayload` |
| Links per chain | 100,000 | `chain.MaxLinks` |
| Chain size (payload, signature and co-signature bytes of all links) | 16 MiB (16,777,216 bytes) | `chain.MaxChainBytes` |
| Device and recovery name | 1 to 64 bytes | `chain.MaxName`, `names.MaxLen` |
| Token (account, session, reset ID, blob ID) | 1 to 64 bytes | `names.MaxLen` |
| Clock skew for link times and `sent_at` | 5 minutes | `chain.MaxSkew`, `envelope.MaxSkew` |
| Enrollment key lifetime | 30 days | `chain.MaxEnrollment` |
| Devices per enrollment key | 1 to 1,000 | |
| Age of a recipient's current key for senders | 8 days | `chain.MaxKeyAge` |
| Active devices per account | 100 | enforced by the relay |
| Envelope header | 4 KiB (4,096 bytes) | `envelope.MaxHeader` |
| Envelope (header, sealed and signature bytes) | 448 KiB (458,752 bytes) | `envelope.MaxEnvelope` |
| Message text | 64 KiB (65,536 bytes) of UTF-8 | `envelope.MaxText` |
| Files per message | 5 | `envelope.MaxFiles` |
| Envelope freshness | 7 days + 1 hour | `envelope.Freshness` |
| File plaintext | 25 MiB (26,214,400 bytes) | `filecrypt.MaxSize` |
| File name | 255 bytes | |
| Grant plaintext | 28,835,156 bytes | `pairing.MaxGrant` |
| Grant `sealed` | 28,835,156 + 1,136 bytes | |
| Encryption key rotation interval | 7 days | client rule |
| Retired key retention | 7 days | client rule |
| Failed approvals | 3 per hour per device | client rule |

## 12. Domain strings

| String | Use | Input |
|---|---|---|
| `falar-device-sign-v1` | HKDF info deriving the Ed25519 key from the seed | no 0x00; section 4.1 |
| `falar-device-id-v1` | device ID hash | `D(domain, sign)` |
| `falar-enc-key-hash-v1` | encryption key hash | `D(domain, pub)` |
| `falar-chain-link-v1` | link hash | `D(domain, lp(payload) \|\| lp(sig) \|\| lp(cosig))` |
| `falar-chain-sig-v1` | link signature | `D(domain, payload)` |
| `falar-chain-cosig-v1` | link co-signature | `D(domain, payload)` |
| `falar-envelope-v1` | HPKE info of an envelope | `D(domain, header)` |
| `falar-envelope-sig-v1` | envelope signature | `D(domain, u32(len(header)) \|\| header \|\| sealed)` |
| `falar-file-v1` | AES-GCM associated data of a file | the 13 bytes alone, no 0x00 |
| `falar-pair-commit-v1` | pairing commitment | `D(domain, id(joiner) \|\| nJ)` |
| `falar-pair-sas-v1` | HKDF salt of the SAS | no 0x00; section 8.2 |
| `falar-pair-transcript-v1` | pairing transcript | `D(domain, C \|\| offer(o) \|\| id(joiner) \|\| nJ)` |
| `falar-pair-grant-v1` | HPKE info of a grant | `D(domain, T)` |
| `falar-pair-grant-sig-v1` | grant signature | `D(domain, T \|\| sealed)` |

The file reference digest `sha256` (section 7) uses no domain string.

## 13. Test vectors

`protocol/testdata/vectors.json` is built from fixed inputs at the time `2026-01-01T00:00:00Z` for the account `example-account`:

| Input | Value |
|---|---|
| Device A seed | 32 bytes of 0x01 |
| Device B seed | 32 bytes of 0x02 |
| Recovery seed | 32 bytes of 0x03 |
| Device C seed | 32 bytes of 0x04 |
| Device A encryption key (private, seed form) | 32 bytes of 0x11 |
| Device B encryption key | 32 bytes of 0x12 |
| Device A rotated encryption key | 32 bytes of 0x13 |
| Device C encryption key | 32 bytes of 0x14 |
| Pairing nonce `nJ` (joiner B) | 32 bytes of 0x21 |
| Pairing nonce `nA` (approver A) | 32 bytes of 0x22 |
| Ed25519 private key seed for `R` in the `non_canonical_a` case | 32 bytes of 0x31 |
| Ed25519 private key seed for `a` in the `small_order_r_mixed_key` case | 32 bytes of 0x41 |

Byte strings in the file are standard base64 and hashes lowercase hex, as on the wire.

- `devices`: for each seed, its recovery string, the derived Ed25519 private key seed (`sign_key_seed`), the public key and the device ID.
- `enc_keys`: for each encryption key, the private seed, the public key, its hash and its key ID.
- `chain`: the genesis link (device A, co-signed by the recovery key), A adding B, A rotating to its new key, and A adding C under the name `Küchen-Tablet`, all at the fixed time. Each entry gives the body as text, the link and its hash.
- `pairing`: B's identity, `nJ`, A's offer at the genesis head with `nA`, and the resulting `C`, `T` (hex) and SAS.
- `ed25519`: signature verdicts, each a public key, a domain, a message, a signature over `D(domain, msg)` and whether it is valid by the verification rule of section 4.1, which includes the key check. `valid` is device A's signature. `small_order_r` uses the identity point as key and as `R` with `S = 0`, which verifies under the cofactorless equation alone and is invalid by the key check and by the `R` check. `non_canonical_r` writes that `R` non-canonically, as `eeff...ff7f`. `s_not_reduced` is device A's signature with the group order added to `S`. `non_canonical_a` uses the non-canonical identity encoding `eeff...ff7f` as key, with `R` the public key of the listed seed and `S` its clamped scalar reduced modulo the group order. The cofactorless equation alone accepts it for any message, and `R` is of large order; it is invalid by the key check, since the key encodes a point of small order. `small_order_r_mixed_key` uses a key that passes the key check: `[a]B + T`, where `a` is the clamped scalar of the listed seed (as an Ed25519 private key seed) and `T` is the order-8 point `c7176a70...ac037a` of section 4.1. Its domain is `d` and its message is `mixed x`: the first of `mixed `, `mixed x`, `mixed xx` and so on for which `k = SHA-512(R || key || D(domain, msg))` modulo the group order is a multiple of 8. `R` is the identity encoding and `S` is `k * a` modulo the group order, so the cofactorless equation alone accepts it; it is invalid by the `R` check.
- `file`: a plaintext, its ciphertext and its reference.
- `envelope`: an envelope from A to B, sealed to B's key, at chain position 3, carrying the file's reference with a `blob_id` and a text that holds every character class the encoder escapes (control characters, `"`, `\`, `<`, `>`, `&`, U+2028, U+2029) as well as U+007F and other non-ASCII characters, which it writes raw. It gives the header as text, the message plaintext, B's private key (`open_key`) and the envelope.

Every value except the file and envelope ciphertexts follows from the inputs and must be reproduced exactly. The file and envelope use fresh randomness each time `vectors.json` is generated; an implementation checks that they decrypt and verify, opening the envelope with `now` set to the fixed time.
