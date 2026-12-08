# The identity sketch: a key that never changes, a handle that can

Status (2026-12-08): a sketch. Nothing here is built. It is the owner's design from the session of 2026-12-07, written down so fgtw, ferros and Photon build one thing.
Every line is marked **decided** (the owner said so), **proposed** (offered in that session and not yet accepted) or **open**.
Its neighbours: photon docs/identity-succession.md (the earlier shape, a rename as a hand-off to a successor identity, which this replaces if it stands), ihi SPAGHETTIFY.md §5.4 (the function as a commitment), ferros docs/IDENTITY-SPACE.md and docs/BOOT.md, BRIDGE.md here.

## 0. The model

**Decided (owner, tentative in his own words: "could be wrong").** The handle is a key in a lookup table. The table returns the identity public key. The identity key never changes, ever, and no user sees it (debug only).

- A rename moves one table entry. Friends hold the identity key, so nothing on their side changes.
- Handles are deduplicated by the table: one key, one identity.
- A renamed handle is **tombstoned and then claimable by someone else** (decided; the owner's reason for renames: a handle picked at twelve is not one to hand out on a form as an adult).

What stands the other way today, and so moves: the identity seed is derived from the handle text (`derive_identity_seed(handle)` in Photon), and friendship, bond and ceremony ids are derived from the participants' handle hashes. Under this model they key on the identity key.

## 1. The mint

**Decided.** The identity key comes from the best randomness there is, and that is wanted regardless of any certificate.

**Decided.** Only a signed Photon kist on a signed ferros build can be trusted to have minted honestly. On Windows, macOS and Linux the machine's owner controls everything beneath the app and "can stuff any values" in, so nothing minted there is certifiable, with or without a chip.

**Proposed.** Mix sources (the kernel's generator and the chip's own) thru a hash, so no single source has to be trusted. A mint record names the ferros build and the kist build that made the key.

**Open.** What vouches for ferros to a remote party (the boot chain's hardware root). Whether an identity may be minted off ferros at all, or only attached there. What total loss means once typing the handle re-derives nothing.

### What ferros holds today (the ferros session's answers, 2026-12-08; its own words on what it did not verify stand)

- **Nothing vouches for a ferros build to a remote party.** Locally, a locked device's bootloader verifies boot and vbmeta against the ferros AVB key, and the kernel runs native code only under a ferros-signed capsule or a ferros-signed warrant naming the kist capsule's BLAKE3. No statement leaves the device: ferros uses no hardware key attestation, and the device key is rooted in the ira, which "binds, it does not protect". The ferros session believes, unverified, that the ira does not fold in the boot key or the lock state, so the same die under another kernel could derive the same device key.
- **A mint record is small to build and only as strong as that.** The kernel knows its own commit, its program set hash, and a kist capsule's BLAKE3 and warrant at start, so a kernel-made, device-key-signed "minted by kist X on build Y" is easy. Its strength is the ira's floor until something hardware-rooted tells a remote party "locked, ferros key". **This is the real open item of the mint.**
- **The generator is KOHI**, not RNDR (absent on the Tensor G3). KOHI mixes health-tested sources and refuses with too few healthy ones; the target is four independent sources. Secrets already take a second independent source: the device-only secret is KOHI gathered fresh for that secret alone, mixed by BLAKE3 with the wairua's keyed stream (`fresh_secret`, `device_secret_mix`). A mint should call that same path. Whether the owner meant this or PIPE, his FPGA generator, by "the good generator" is **open, his to say**.
- **ferros derives the identity seed from the typed handle in several places**: the identity root at attest (AUTH.md), unlock at boot and the kept NFC tags, and the fleet session's origin on a computer (FLEET-SESSION.md §3 and §5: "the handle typed into the window, the seed and the fleet key in RAM only"). The ferros session is keeping handle-to-seed behind one function so this sketch can replace it.

**Open, and owed to the ferros session when settled: what a typed handle yields on a device that holds nothing yet.** Under §0 it yields a lookup to the identity public key, and no secret. The secret that the handle-derived seed supplies today has to come from somewhere else at an attest on a second device, and the bridge's attest on a computer is exactly that case.

## 2. The rename commitment

**Decided.** Bitcoin style: a one-time secret is stored with the identity, hashed into a commitment published at genesis, and never disclosed until a rename.

`C = H(SER("rename-handle-v0", nonce, key_material, …))`

- **Decided: the opening is a fixed size, big-ish, and never changes.** A verifier refuses any other size. (This also removes the long-message attacks on an XOR of hashes; ihi SPAGHETTIFY.md §5.4.)
- **Decided: `H` is built like `handle_proof`**, memory-hard and ending in spaghettify. Spaghettify alone is not memory-hard, and a nonce from a weak generator must not be searchable at hash speed.
- **Decided: the identity itself and the time of mint go inside the opening**, so it is provable who made it and when. The identity key inside also stops a copied `C` being opened for someone else's identity.
- **Decided: the nonce is at least 256 bits from a real generator.** It is the only thing that hides the opening.
- **Decided: the domain tag is versioned** and binds the opening to this one operation.
- **Decided: the reveal goes thru the same ordering that orders claims**, or it can be front-run.
- **Proposed: `SER` is fixed-width fields only.** VSF stores a number at the smallest width that fits, so a careless section would vary in length. Proposed size: `1 << 8` bytes, the typed fields at the front and every byte after them more nonce, never zero padding.
- **Proposed: `key_material` is a one-time hash-based signature key** (Lamport or WOTS), and the rename is signed with it over the new handle and the next commitment. A bare opening proves the right to rename and not which rename; a signature binds the act, and a hash-based one leaves no curve for Shor before or after the reveal. The owner was "not sure about that"; unsettled.
- **Proposed: every rename publishes the next commitment**, or an identity renames once in its life.
- **Open: where the nonce is kept.** Beside the device keys it adds quantum resistance only; kept apart (paper, one ferros device) it is a second factor. A lost nonce means no rename and nothing worse.
- **Open: the alternative** of committing to nothing secret: the one-time public key published in the clear at genesis.

`C` sits beside the handle proof in the genesis, never inside it: the proof must be computable from the typed handle alone.

## 3. The interval

**Decided.** One interval, both ways: `1 << 55` Eagle oscillations, 25,365,107 s, about 293.6 days.

- From the mint, a rename is allowed once the interval has passed.
- After a rename, the old handle is tombstoned for the same interval before anyone may claim it.

The owner chose this timer knowingly, because every rename has a hard network cost (§4); it is his exception to "edges, not timers" and is not to be generalised.

**Proposed.** It is measured between the identity's own ordered records (genesis, or the last rename), both stamps Eagle time, never against a node's clock; the check is one comparison of two stored numbers.

## 4. What a rename costs the network

The memory-hard check is paid by every verifier, which is why §3 exists. **Proposed**, to keep it to one evaluation a real rename:

0. **A cheap gate first.** The rename record is signed by the identity's device chain, and the interval is two numbers. A node runs the memory-hard check only on a record that passed both, so a stranger makes nobody burn memory and the identity gets one opening per commitment.
1. **Verify on need.** Nodes carry a record after the cheap gate and run the expensive check the first time they resolve that handle, then keep the verdict.
2. **Ask the nodes closest to the key before it has spread.** The renamer publishes to the nodes closest to the old and the new handle; a lookup asks the same nodes, which works the moment the publish lands. The owner's check of 42 random peers confirms the spread afterwards and cannot serve before it.

Validity needs no agreement (the record proves itself); order does, and it is the same problem as any first claim of a handle.

## 5. Nobody ages out

**Decided, hard (owner 2026-12-07: "do not ever delete someone's bitcoins").** Nothing that stands for a person or one of their devices is deleted, hidden from a lookup or skipped because time passed. A tombstone is the owner's own signed act, not an expiry.

## 6. Who builds what

| Piece | Where |
|---|---|
| The table's records (claim, rename, tombstone), their signing and their checks; the commitment and its opening; the interval | fgtw |
| The mint: the generator, the mixing, the mint record naming both builds; where the nonce is kept on a ferros device | ferros |
| Friends' rows and conversation ids keyed on the identity key; the migration of every existing friendship | Photon |
| The commitment function's argument and its measurements | ihi |

## 7. Open, in one list

- Who orders two claims of one handle once fgtw.org is not the arbiter.
- How a first device, with no sibling, proves it owns a table entry.
- The second gate of a rename: a hash-based one-time signature, or the opening alone under strict ordering.
- Where the nonce lives.
- Whether an identity can be minted off ferros.
- The migration from handle-derived seeds and ids, and whether it is a flag day.
