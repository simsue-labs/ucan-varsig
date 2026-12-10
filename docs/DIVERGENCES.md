# Divergences between the three implementations

Milestone 2 asks not only that JavaScript, Go and Rust agree, but for a written list of the
divergences found while making them agree and how each was resolved. This is that list.
Each entry is a place where two honest implementations produced different bytes or
different accept/reject decisions, or would have if not handled; none of them changes the
format, which is the point — the format was already exact, the *readers* had to be told
what "exact" means.

The three readers are `vectors/check.js` (the reference, ethers), `interop/go` (go-ethereum
secp256k1) and `interop/rust` (k256). All three pass all thirteen vectors at commit
`0092212e`.

## 1. The recovery byte: 27/28 versus 0/1

**What happened.** ethers writes the recovery parity as `v = 27 + parity`. go-ethereum's
`crypto.SigToPub` and k256's `RecoveryId::from_byte` both expect `0`/`1` and reject a
`27`, so a Go or Rust reader that passes the byte through recovers nothing (or, worse,
recovers the wrong key when the value happens to be in range).

**Resolution.** Both consumers normalise `if v >= 27 { v -= 27 }` before recovering. The
vector file keeps ethers' representation, because it is what a wallet produces and what a
reviewer will compare against; the specification says the signature is 65 bytes
`r || s || v` with `v` in `{27, 28}`, and every consumer normalises on read. The Go
program's comment names the reason so a future reader does not "clean it up".

## 2. `uint8` in the receipt struct

**What happened.** The Go consumer handled `uint64` and `uint256` and failed on
`receipt:valid` with `unknown type uint8` — `Receipt.status` is a `uint8`. A
type-by-type switch is the natural first cut and it silently covers only the types the
author happened to look at.

**Resolution.** Both consumers now treat every `uintN`/`intN` as a 32-byte big-endian
word (the EIP-712 rule for all integer widths). The Rust reader did this from the start
because the failure was already known from the Go pass — which is itself the argument for
having two consumers rather than one.

## 3. Numbers that do not survive JSON

**What happened.** `exp` and `nbf` are `uint64`. In JSON they are integers, and a reader
that parses them as IEEE-754 doubles loses precision above 2^53. The vectors carry them
twice for this reason: `message` (the typed data the digest is computed over, with JSON
numbers) and `messagePlain` (the UCAN payload, with every `uint64` as a decimal string).
A consumer that hashes `messagePlain` without converting would compute a different digest
for any expiry past 2^53 — which is 285,000 years away, so it would never be caught by a
failing test.

**Resolution.** The digest is always computed from `message`, never from `messagePlain`;
`messagePlain` exists to describe the payload and to let a consumer rebuild `message`
itself. The rule is written into `SPEC.md` §4 and into the `$comment` of the vector file,
and both non-JS consumers take `message` as the hashing input.

## 4. Arrays: elements are hashed, not concatenated strings

**What happened.** `prf` is `bytes32[]` and `att` is `Capability[]`. The naive encoding of
an array is "concatenate the values' hex and hash", which is wrong twice: for `bytes32`
the values are already 32 bytes and must be concatenated raw, and for a struct array each
element is its own `hashStruct`. A reader that gets this wrong still passes the
single-element cases, so the failure hides until `delegation:attenuated` (two-link chain,
still one `prf`) or a multi-capability delegation.

**Resolution.** Both consumers encode `bytes32[]` as `keccak256(concat(raw32...))` and
struct arrays as `keccak256(concat(hashStruct(element)...))`, following EIP-712. The new
`delegation:attenuated` vector exists partly to keep this path exercised.

## 5. The domain's field order is declared, not alphabetical

**What happened.** `EIP712Domain` carries `name`, `version`, `chainId` and `salt`. EIP-712
orders struct *fields* as declared and only *type dependencies* alphabetically. A reader
that sorts the domain fields alphabetically (`chainId, name, salt, version`) gets a
different separator for every vector and would fail loudly — but a reader that sorts only
when it has more than one dependency can pass months of tests before it breaks.

**Resolution.** Both consumers declare the domain fields in the order the protocol uses
(`name, version, chainId, salt`), and the order is stated in `SPEC.md` §2. The vector file
carries the full `types` map, so a consumer can also read the order instead of hard-coding
it; neither consumer does, which is a deliberate choice: the vector is the check, and a
hard-coded order that drifts is exactly what the vectors must catch.

## 6. Hex: prefix, case and length

**What happened.** `digest`, `signature` and `bytes32` values are `0x`-prefixed lowercase
in the file. Go's `encoding/hex` accepts either case but not a `0x` prefix; Rust's
`u8::from_str_radix` pair loop needs the prefix stripped and an even length. The first Go
run failed on the prefix, not on the cryptography.

**Resolution.** Both consumers strip `0x`, compare digests case-insensitively, and refuse
a `bytes32` whose length is not 64 hex characters rather than zero-padding it. A
zero-padding reader is the dangerous one: it would accept a truncated caveat hash and
compute a digest over a value the wallet never showed.

## 7. DER versus raw signatures on the passkey path

**What happened.** A WebAuthn (ES256) assertion carries its signature in ASN.1 DER, not as
the fixed 64-byte `r || s` that most secp256k1 APIs take. Go's `ecdsa.VerifyASN1` and
p256's `Signature::from_der` both expect DER; a consumer that reaches for
`Signature::from_slice` on a Rust side, or for `crypto.Verify` with a fixed-size buffer on
a Go side, fails on every valid assertion while reporting "signature does not verify" —
the same message a genuinely tampered assertion produces, which is the dangerous part.

**Resolution.** Both consumers parse DER explicitly, and both report the reference's reason
strings (`unexpected ceremony`, `challenge is not a 256-bit digest`,
`challenge does not match this delegation`, `signature does not verify`). Matching the
*reason* is deliberate: an implementation that rejects the right vector for the wrong
reason is still wrong, and the vector file states which reason is expected.

WebAuthn vectors: 4/4 in JavaScript, Go and Rust.

## 8. The verifier has to canonicalise, not just recompute

**What happened.** The digest consumers take `message` — the struct, with caveats already
hashed — so they never had to implement canonical JSON. A verifier cannot: it is handed
`{payload, sig}` and must hash the caveat and argument objects itself, sorting keys, writing
integers without a leading zero or an exponent, and keeping arrays in order. Both ports
implemented it (`interop/go/verify.go`, `interop/rust/src/verify.rs`), and both produce the
same digests as ethers on all thirteen vectors — which is the check that the canonicalisation
rules in §4 are complete enough to implement from the document.

**Known gap, stated rather than hidden.** Neither port implements Unicode NFC normalisation
of strings before hashing (§4 rule 3). The vectors contain no decomposed strings, so this is
untested there; a future vector with `café` written two ways would catch it. Until then the
gap is a documented divergence, not a silent one.

## What this list says about the format

None of the six required a change to the bytes a wallet signs. Every one of them is a
reader's assumption about *how to read* an exact value, and each was caught by a vector
rather than by a user. That is the property milestone 1 was supposed to buy, and the
reason milestone 2 is about consumers rather than about the codec: a format is only as
portable as its least careful reader.
