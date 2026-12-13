# Methalox Hardware Wallet Signing Specification

Version: envelope version 1 (draft for a chip or device partner)
Status: software side built and tested in `crates/methalox-coldsign`. No device, chip or transport driver exists yet.
License: BUSL-1.1, as the rest of this repository.

This document says what a signing device must do so a Methalox wallet can use it. It is written so a
chip or device maker can build against it. Where something is a choice we have not confirmed, it
says so (section 14). It makes no claim about any vendor's part and quotes no speed figure for
any chip, because we have none that we can cite.

Words in capitals (MUST, SHOULD, MAY) have their usual standards meaning.

## 1. What this is, and what it is not

A cold wallet keeps the account's private key on a separate device. The wallet builds an unsigned
transaction, sends it to the device, the user checks it on the device's own screen and approves,
the device signs, and the wallet broadcasts the signed transaction. The private key never leaves
the device.

Built (code that compiles and tests that pass, in `crates/methalox-coldsign`):

- the request and response envelopes, and their strict parsers;
- the rules for what a device must show, with the code that derives it from the bytes being signed;
- device-independent frame splitting and reassembly (for QR, USB, NFC);
- the `HardwareSigner` trait any device implementation plugs into;
- the wallet flow that uses any such device and checks what comes back;
- a software emulator for tests (feature `emulator`; keys are made in memory and never stored).

Not built: any real device, any secure-element firmware, any QR, USB or NFC driver, any attestation
scheme, any connection to the node, the mempool or consensus. The chain's transaction format and
its field order are unchanged.

## 2. Which device first

Be clear-eyed about the hardware:

- Ring and card products on the market today that we know of sign with ECDSA or EdDSA. Those
  signature types cannot produce an ML-DSA-44 signature. A stock ring or card cannot hold a
  Methalox key. Check any specific part's data sheet; do not rely on this sentence for a vendor.
- An NFC ring needs a secure element that can run ML-DSA-44 key generation and signing within the
  ring's power and memory. Secure elements with post-quantum signing are only now emerging. We have
  not verified any specific part and this document does not name one.
- The likely first device is therefore an **air-gapped signer**: a small board with a screen,
  buttons and a camera, never connected to a network, exchanging animated QR codes with the
  wallet. The envelope and framing are the same for every device class, so a USB token or an NFC
  ring later uses the same wallet code.
- Size matters for a ring. An ML-DSA-44 signature is 2,420 bytes. The second signature on major
  actions, SLH-DSA-SHA2-192s, is 16,224 bytes. Over a link with 238 payload bytes per frame (the
  NFC short-APDU profile, section 9) a signed response with the ML-DSA-44 signature alone is 16 frames and
  a response with both signatures is 85 frames. Whether a given ring can produce, buffer and send
  that is a question for the chip maker. The SLH-DSA signature is optional for a device
  (section 4); it is required only for major actions.

## 3. Roles and trust

- The **wallet** is trusted by the user for building the request and verifying the answer, but is
  assumed to run on a general-purpose computer that may be compromised.
- The **device** is the only party that is trusted to show the user the truth and to hold the key.
- The **link** (QR, USB, NFC, anything) is untrusted. A hostile or faulty link or wallet can change,
  drop, reorder or replay bytes.

Everything in this specification follows from one rule: **the device signs only what it has itself
decoded from the bytes it signs and shown to the user.** Display text in a request is never trusted.

## 4. Required algorithms

| Algorithm | Standard | Public key | Signature | Required |
|---|---|---|---|---|
| ML-DSA-44 | FIPS 204 | 1,312 bytes | 2,420 bytes | Always. It is the account's primary signature. |
| SLH-DSA-SHA2-192s | FIPS 205 | 48 bytes | 16,224 bytes | Only for major actions. A device without it can still be a normal wallet. |

Sizes are those of the standards' parameter sets; the code pins them as constants.

ML-DSA-44 details:

- The device signs the **signing bytes** of the request directly (pure ML-DSA, empty context
  string). It does not pre-hash and does not sign the envelope.
- The signature on the chain is tagged: `0x01 ‖ 2420-byte signature`. The wallet adds the tag. The
  account public key is tagged the same way: `0x01 ‖ 1312-byte key`. The address is
  `hex(SHA-256("METHALOX-ADDR-V13\0" ‖ tagged public key))`.
- **Hedged or deterministic signing.** FIPS 204 allows both. Hedged signing mixes fresh randomness
  into every signature; deterministic signing gives the same signature every time for the same key
  and message. The chain verifies both identically, and the wallet accepts both. Recommendation:
  use hedged signing when the device has a good random source, because added randomness is a
  countermeasure against some side-channel and fault attacks on the signing computation. Use
  deterministic signing only if the device has no suitable random source, and then treat
  side-channel resistance as a design item. This is the device maker's choice and is not visible
  in the protocol.

SLH-DSA-SHA2-192s details:

- Context string: `METHALOX-MAJOR-ACTION-SLH-DSA-SHA2-192s-V1` (FIPS 205 context signing).
- Message: `action tag (1 byte) ‖ signing bytes`. The tag is the request's major-action tag, so a
  signature for one action does not verify as another.
- The device holds one SLH-DSA key pair in addition to the ML-DSA-44 pair. Its public key is
  returned in the response and must be the one the device reported earlier.

The major actions and their tags (as in `methalox-crypto`): 1 founder rotation, 2 founder recovery,
3 CEX switch, 4 lamp retirement, 5 lamp replacement, 6 canary safety-mode exit, 7 founder lock
extension. Tag 0 means "not a major action".

## 5. Keys

- Key generation MUST happen inside the secure element, using its true random number generator.
- The private keys MUST NOT leave the secure element in any form through any interface the wallet
  or the link can reach. There is no "export key", "sign this hash" or "raw sign" command.
- A device MAY derive its ML-DSA-44 key pair from a 32-byte seed (FIPS 204 key generation takes one)
  to make a backup possible. Whether, and how, a seed is backed up is a device-maker decision
  (section 14); the wallet does not see it.
- A key is selected by the request's **key reference**: up to 32 opaque bytes, empty for the
  device's default key. The device defines what the bytes mean (a slot number, a path). A request
  for a key reference the device does not hold MUST be refused with `KeyUnavailable`.
- A device MUST refuse a request whose transaction names a sender public key other than the
  selected key's.

## 6. Envelope formats (version 1)

All integers are big-endian. Both envelopes are **canonical**: exactly one byte string is valid for
a given content. A parser MUST reject anything else, including trailing bytes.

### 6.1 Request (wallet to device)

| Field | Size | Rule |
|---|---|---|
| magic | 4 | `4D 58 43 53` ("MXCS") |
| message type | 1 | `0x01` |
| version | 1 | `0x01`. Any other value is rejected. |
| chain id length, chain id | 1 + n | n at most 32. Must be exactly `methalox-v13`. |
| key reference length, key reference | 1 + n | n at most 32 |
| signature flags | 1 | bit 0 (ML-DSA-44) MUST be set; bit 1 (SLH-DSA-SHA2-192s) set for a major action; other bits MUST be 0 |
| major action | 1 | 0 if bit 1 is clear; 1 to 7 if bit 1 is set |
| kind | 1 | 1 transfer, 2 stake |
| amount | 8 | u64, the transaction's amount |
| fee | 8 | u64, the fee the chain charges for this transaction |
| from | 1 + n | printable ASCII, 1 to 128 bytes |
| to | 1 + n | printable ASCII, 1 to 128 bytes |
| asset | 1 + n | printable ASCII, 1 to 128 bytes |
| signing bytes length | 4 | at most 16,384 |
| signing bytes | n | see section 7 |

The maximum request is 16,866 bytes (16,384 of signing bytes plus 482 of the other fields at their
limits); input longer than that is rejected before parsing.

**Request hash:** `SHA-256("METHALOX-COLDSIGN-REQUEST-V1\0" ‖ request bytes)`.

### 6.2 Response (device to wallet)

| Field | Size | Rule |
|---|---|---|
| magic, message type, version | 4 + 1 + 1 | `4D 58 43 53`, `0x02`, `0x01` |
| request hash | 32 | the hash of the request this answers |
| status | 1 | 0 signed; otherwise a refusal: 1 user declined, 2 unsupported, 3 key unavailable, 4 busy or locked, 5 policy rejected |

A refusal ends there. A signed response continues:

| Field | Size | Rule |
|---|---|---|
| signature flags | 1 | must equal the request's flags |
| ML-DSA-44 public key | 1,312 | the key that signed |
| ML-DSA-44 signature | 2,420 | over the request's signing bytes |
| SLH-DSA public key | 48 | present only if flag bit 1 is set |
| SLH-DSA signature | 16,224 | present only if flag bit 1 is set |

A signed response is 3,772 bytes (ML-DSA-44 only) or 20,044 bytes (both).

### 6.3 What the request hash does, and does not, do

The request hash lets the wallet reject an answer meant for another request at once. It is not
what protects the user. An answer replayed against a different transaction also fails because the
signature covers the transaction's own bytes (nonce and timestamp included), and the wallet
verifies that signature against its own copy of those bytes. Both checks are made.

## 7. The signing bytes and the display (the heart of the device's job)

The **signing bytes** are exactly what the chain verifies:

```
"METHALOX-TX-V13\0" ‖ u64 little-endian(length of chain id) ‖ chain id ‖ bincode(transaction with an empty signature)
```

The transaction is the chain's `Transaction` struct serialized with bincode 1 (fixed-width
little-endian integers, u64 length prefixes), with field order frozen: from, public_key, to, amount,
kind, signature, timestamp, nonce, commitment, blinding_factor, asset.

A device MUST, before it shows anything:

1. check the domain prefix and that the chain id equals `methalox-v13` (otherwise refuse);
2. decode the transaction and check that re-encoding it gives the same bytes (non-canonical bytes
   are refused), and that its signature field is empty;
3. check that the sender public key is the selected key's tagged public key (scheme byte `0x01`) and
   that `from` is the address of that key;
4. accept only the kinds in this version: **transfer**, and **stake** whose amount equals the
   transaction amount and whose validator key field is empty. Everything else (including private
   settlement anchors) is refused as unsupported;
5. require `commitment` empty and `blinding_factor` 0, so no field that affects the transaction is
   hidden from the user;
6. compute the fee by the chain's rule (10 basis points of the amount, rounded down, for transfers;
   0 for stake) and compare it, and every other summary field in the request, with the values it
   decoded itself. Any difference means refuse; the device never displays the request's own text.

The wallet-side reference implementation of steps 1 to 6 is `DisplaySummary::from_signing_bytes` and
`SigningRequest::parse` in `crates/methalox-coldsign`.

Implementing bincode decoding of this struct on a small secure element is a real cost. Section 14
lists a possible simpler design to discuss with the chip partner.

### 7.1 What the screen shows

The device MUST show, and the user MUST be able to read in full before approving:

- the action (TRANSFER, STAKE), and, for a major action, the major action's name in words;
- the **complete** recipient address (64 characters in practice; if the screen cannot show it at
  once it must scroll or page through every character, not truncate the middle);
- the amount and the asset name, as the integer in the chain's base units. The protocol applies no
  decimal scaling; a device or wallet that shows a decimal form must say so;
- the fee;
- the sender's address (in full, or at least its short form: the first 8 and last 6 characters), so
  the user knows which account is signing.

Display text is printable ASCII only (0x20 to 0x7E). A request carrying anything else in `from`,
`to` or `asset` is refused, which keeps look-alike and text-direction-override characters off the
screen.

### 7.2 Confirmation

- Approval MUST be a deliberate physical action on the device (a button press), never available
  to the wallet or the link.
- Every request needs its own approval. No batching, no "approve everything for a while".
- The device signs after approval only. It MUST NOT sign and then ask.
- Declining returns a refusal with no signature (`UserDeclined`). A timeout is a decline.
- The device MAY apply its own policy (a PIN, spending limits, an allow-list). A policy refusal
  returns `PolicyRejected`.

## 8. Attestation (optional)

A device MAY offer a way for the wallet to check that it is a genuine device of a known maker.
Methalox defines the hook and no scheme:

- The wallet sends a random 32-byte challenge. The device answers with a 16-bit **format**
  identifier and a **statement** (bytes).
- A sound scheme binds the challenge and the device's public key(s) to a key the maker certifies.
  Which scheme, which certificate chain and which formats exist is for the chip partner to define;
  `0xFFFF` is reserved for the test emulator and a real scheme MUST NOT use it.
- The wallet decides whether to require attestation. When it does, a device without one is
  rejected, and so is one whose statement the wallet's verifier does not accept.
- Attestation shows what a device claims about itself. It does not replace the display and
  confirmation rules above.

## 9. Transport framing

Messages are split into frames so the same bytes can travel as animated QR codes, USB reports or
NFC APDU payloads. A frame:

| Field | Size |
|---|---|
| magic `4D 46` ("MF") | 2 |
| version `0x01` | 1 |
| message id | 4 |
| sequence number (from 0) | 2 |
| total frames | 2 |
| payload length | 2 |
| payload | n |
| CRC-32 over all previous bytes of the frame | 4 |

CRC-32 is the common CRC-32 (ISO-HDLC): reflected polynomial `0xEDB88320`, initial value and final
XOR `0xFFFFFFFF`; the check value for the ASCII string `123456789` is `0xCBF43926`.

Frame size by profile (constants in the code):

| Profile | Whole frame | Payload per frame | Basis |
|---|---|---|---|
| NFC short APDU | 255 | 238 | ISO 7816-4 short APDUs carry at most 255 data bytes |
| USB HID report | 64 | 47 | a 64-byte report |
| Animated QR | 800 | 783 | our choice for reliable camera reads, not a measurement |

Frames needed for the golden-vector transfer request (1,745 bytes), a signed response with one
signature (3,772) and a response with both (20,044), from those payload sizes:

| Profile | request | one signature | both signatures |
|---|---|---|---|
| NFC short APDU | 8 | 16 | 85 |
| USB HID | 38 | 81 | 427 |
| Animated QR | 3 | 5 | 26 |

Rules for the receiver:

- Reject a frame with a wrong magic, an unknown version, a length that does not match, a bad CRC,
  or a sequence number outside the total. A rejected frame changes nothing.
- Accept frames in any order. A repeated identical frame is ignored; a repeated sequence number with
  different content is an error.
- A message is at most 32,768 bytes and 4,096 frames. Frames of another message id or a different
  total than the one in progress are rejected.
- When the link stops, the receiver can tell which sequence numbers are missing and ask for exactly
  those again (how it asks is outside this document: a QR screen can show the list, a USB or NFC
  link can send it).

**The CRC catches accidents, not attackers.** It is not authentication. Against a hostile link, safety
comes from the device decoding what it signs (section 7) and the wallet verifying the signature
over its own bytes (section 10).

## 10. What the wallet checks (so you know what you cannot get away with)

Before a request is sent: the device's capabilities (envelope version 1; ML-DSA-44; SLH-DSA when the
action is major; the request fits the device's maximum message size) and that the device's key is
the sender's key and gives the sender's address.

After the answer: it is bound to this request's hash; it carries the same key the device reported;
it has exactly the signatures that were requested (no more, no fewer); the ML-DSA-44 signature
verifies over the wallet's own signing bytes; for a major action the SLH-DSA signature verifies as well,
under the context and message of section 4; and the assembled transaction passes the same stateless
check a node applies.

## 11. Capability report

A device reports: firmware version (three numbers), the envelope version it speaks, the algorithms it
supports (ML-DSA-44 always; SLH-DSA-SHA2-192s optionally), and the largest request it accepts
in bytes. A major action on a device without SLH-DSA is refused by the wallet before anything is sent;
a device that is sent one anyway MUST refuse it with `Unsupported`, and MUST NOT show it to the user.

## 12. Security requirements, summarized

1. Keys are generated in, and never leave, the secure element.
2. The only operation that uses a key is "sign this request after the user approves it".
3. The device decodes the bytes it signs and shows the user what it decoded; it ignores the
   request's own summary except to compare.
4. Approval is a physical action on the device, once per request.
5. Unknown versions, wrong chain ids, oversize or non-canonical input are refused before any display.
6. The device MUST NOT sign anything that is not a well-formed request in this format. In particular
   it MUST NOT sign arbitrary data, raw hashes, or messages under another domain.
7. Firmware updates MUST be authenticated by the maker's key (and SHOULD be signed with a
   post-quantum signature, or the device's whole security rests on a key a future quantum computer
   could break). The mechanism is the maker's.
8. Resistance to physical, side-channel and fault attacks is the chip maker's to design and to have
   evaluated independently. This specification does not claim any level of it.

## 13. Test vectors

The Rust tests are the conformance reference (`crates/methalox-coldsign/tests`). The envelope golden
test builds a request from a key made with a fixed seed, so the vector is reproducible; it pins the
request length, the header bytes, and SHA-256 of the whole request. Framing has a full-frame golden
vector, and the CRC check value above is tested.

Golden request (transfer of 1,000,000 base units, key reference slot 3, ML-DSA-44 only), header up to
the `from` field:

```
4d58435301010c6d657468616c6f782d763133040000000301000100000000000f424000000000000003e840
```

Total length 1,745 bytes. SHA-256 of the whole request:
`3703f1630344565a64a5c4d4d68a36d2caabf1a380dc0cf5837ec9a334e8e7f2`. Request hash:
`d7edfff3c1426b17b1a609ed50d7e8b2dbb73bb4cd8d4a947df78d0da5ff0d04`.

Framing vector: message `"METHALOX!"` (9 bytes), message id `0x01020304`, frames of at most 21 bytes
(4 payload bytes each):

```
4d4601010203040000000300044d4554480580a486
4d460101020304000100030004414c4f58e37def0c
4d46010102030400020003000121d386ee4c
```

A partner should add vectors for their own device: a request the device accepts, and the signed
response, verified with the wallet code.

## 14. Choices to confirm (open)

These are our defaults. Each needs a decision from Jonny, the chip partner, or both.

1. **Device-side parsing.** We require the device to decode the bincode transaction itself so it can
   show the truth. That is the safest design but heavy for a tiny secure element. An alternative: the
   wallet sends a compact, fixed-layout "display record" (to, amount, asset, fee, kind) plus a
   hash of the rest, and the transaction format gains a signing-bytes form the device can build
   without bincode. That changes how transactions are signed on the chain and needs a protocol decision
   before it is built. Not done.
2. **Transaction kinds.** Version 1 cold-signs transfer and stake only. Private settlement anchors
   and the founder and witness kinds are not included.
3. **Major actions.** The chain does not yet have transaction kinds that carry a second signature.
   Today the wallet returns the SLH-DSA signature beside the transaction. Where it travels on the chain
   is for the protocol to decide when those kinds are built.
4. **Hedged versus deterministic ML-DSA-44** (section 4): the device maker's choice. We recommend hedged.
5. **Key backup and recovery:** seed backup, or none and rotate the key if the device is lost, is a
   product decision for Supply Shock. The chain already has founder rotation and recovery for the
   founder keys; ordinary accounts have no recovery.
6. **Attestation scheme and format ids.**
7. **Amount display units.** Base units, until the chain defines a display decimal.
8. **QR frame size** (800 bytes) is a choice that should be tuned on the real screen and camera.
9. **Key reference semantics.** Opaque 0 to 32 bytes; a derivation-path convention for post-quantum
   keys has not been defined.
10. **Re-asking for missing frames** is left to each transport.

## 15. Version policy

Unknown envelope versions are rejected, never guessed at. A change to any field, a new kind or a new
algorithm is a new version; this crate and the device must both support a version to use it.
