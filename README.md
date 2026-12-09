<p align="center">
  <img src="fgtw.webp" alt="FGTW: Fractal Gradient Trust Web" width="360" />
</p>

# fgtw: Fractal Gradient Trust Web

The client substrate for **TOKEN identity**: one identity, many apps.

A calendar, a messenger, any TOKEN app rides the *same* fleet (same device keys, same membership chain, same per-member fan-out) and stores its own state in its own sealed scope.
This crate is that substrate, shared by every app and by the FGTW worker itself.

> **Status: `0.0.2`, in use and still moving.**
> The substrate has migrated in from an existing implementation (`photon`): steps 0 to 4 of [`MIGRATION.md`](MIGRATION.md) are done, and the fleet and pairing slice of step 5.
> Photon, ferros and the FGTW worker build against this crate.
> The API still changes from one version to the next, and the crate builds against sibling checkouts of `vsf`, `voca` and `ihi` (path dependencies in `Cargo.toml`).

## What it is

Most systems bolt identity onto each app.
FGTW inverts that: your **fleet**, the set of devices you own as a signed, hash-chained membership record, is the identity, and every app you run rides it.
Add a device once and every app gains it; revoke a device once and every app loses it.

Each app gets its own **sealed scope** in the fleet's shared state, so a calendar's events and a messenger's roster live side by side, each readable only by an authorized member device, never by the storage that holds them.

## Shape

The base is `no_std` + `alloc` and always compiled; everything else is a feature.
The worker and every client run the *same* fold and the *same* verification, so there is no client/server drift.

| Feature | What it adds |
|---|---|
| (base) | `keys` (the device keypair), `fleet` (the membership chain: fold, verify, extend, the VSF op codec), `attest` (resume, join, mint or wait, as one pure function), `pq` (key bundles and three-scheme verification: Ed25519, Falcon-512, SLH-DSA), `release` (the pinned release key), `space`, `prefs` and `person` (the person's identity space and what is kept in it), `alias`, `binding` and `alias_devices` (a kist's alias and the devices it vouches for), `phonebook`, `traverse` and `pipe` (the peer registry, NAT traversal and the relay pipe, all sans-io), `rough_place` |
| `std` (default) | the OS clock and RNG, `traverse::session`, and with `fanout`: `scoped_blob` and `fstate` (fleet-shared state) |
| `fanout` | `fanout` (the fleet key sealed to each member device), `pair` (the pairing words), `protocol` (the frames between fleet devices), and the seal side of `space` and `person` |
| `sign` | the deterministic signing side of `pq` (`SigningBundle`), alloc only |
| `protocol` | `client` (fetch-then-sign, publish, ensure_member, the fan-out fetch and verify, over the app's own `FgtwTransport`), `held` (the chains and fan-outs a device holds, peers first) and `sponsor` (the sponsor's half of a device add); implies `fanout` and `sign` |
| `client` (default) | `std` + `protocol`, with the OS RNG for SLH-DSA signing and vsf's text encoder |
| `profile` | `profile` (signed, revisioned profile records) and `people` |
| `flow` | `flow`: join, add and depart as UI-free machines, events in and actions out ([`FLOWS.md`](FLOWS.md), [`GRAPH.md`](GRAPH.md)) |
| `bridge` | `bridge`: one device of a fleet working another ([`BRIDGE.md`](BRIDGE.md)) |
| `roots`, `roots-handle` | `roots`: the one function from an identity seed, or with `roots-handle` a typed handle, to the identity's roots |
| `text` | `text`: the fleet's and the identity's words in sixteen languages, and the one language list |
| `security` | `security`: the Security page as one model for every app; implies `text` |

The crate does no I/O of its own: the app brings the transport (`client::FgtwTransport`), the roster seal (`client::FleetSealer`) and the storage of what a device holds (`held::ChainHold`, `held::FanoutHold`).
Without `std` the embedding also gives it the time (`set_clock`) and the entropy (`set_entropy`) before anything is stamped or minted; `set_log` gives it somewhere to say what it did.

```toml
fgtw = { version = "0.0.3", default-features = false, features = ["protocol"] }
```

Design notes that are not yet code: [`IDENTITY.md`](IDENTITY.md) (a sketch, nothing built) and [`PULSE.md`](PULSE.md) (anchored time, nothing built).

## What's here vs not

**Here (generic identity substrate):** the device keypair, the attest verdict, fleet membership, the fan-out of the fleet key, fleet-shared state, the person's identity space, scoped blobs, the peer registry and traversal, the frames between fleet devices and the client protocol over them.

**Not yet here:** announce and challenge, and avatar and blob storage on FGTW (`blob` is an empty module), still live in `photon` (steps 5 and 6 of [`MIGRATION.md`](MIGRATION.md)).

**Not here (app-specific):** messaging (key exchange, transport, presence, conversations) stays in the app.
FGTW is *who you are across your devices*, not *how you talk*.

## Security model, honestly

- **Held everywhere, readable nowhere.** Peers and the backing store hold only ciphertext; keys are sealed per-device in the fan-out.
- **Integrity over availability.** State is fetched by newest signed epoch, so a query can be *denied* by unavailable or lying nodes but never *deceived*: one honest, reachable copy is enough, and the rest can be hostile.
- **Revocable at rest.** Because the vault-wrapping key is fetched from the fan-out rather than stored on the device, removing a device stops it decrypting even its *local* data: revocation reaches backward, not just forward.
- **The honest floor.** Live-RAM key extraction and hibernation are not closeable in userspace; those are the hardware-sealing (secure-element / PIPE) endgame.
  Software raises the bar a lot; silicon draws the floor.

## License

MIT OR Apache-2.0.
