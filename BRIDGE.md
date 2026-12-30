# The bridge

Status (2026-12-27): the session, the verb list, the request codec, the carrier's documents and the local door are built in `src/bridge.rs` and tested in memory. Photon carries them between two devices of a fleet and hosts five verbs (photon `src/ui/photon_app/fleet_bridge.rs`); ferros hosts its own slice. Neither has yet been run between two devices in the field.
The owner, 2026-12-07: "the bridge is a FGTW thing, currently it's a Photon thing. ferros needs to be able to control another ferros device without Photon installed"; "each request will be a 256 bit command that either exists or does not"; "No ad-hoc, I like nice organized lists that have a single source."
Its neighbours: ferros docs/FLEET-SESSION.md (the same session with a locked far device, proposed), photon docs/bridge.md (the bridge as Photon ships it today, riding a sibling's conversation), and rustdesk src/fgtw_auth.rs (the handshake this one is taken from, in the field since 2026-08).

## 0. The rule

A bridge is between two devices of one fleet: the **operator** (the device in hand) and the **host** (the device being worked).
The operator's attest is the consent for every request; nothing is pressed on the host.
An operator nobody is attested on can ask for nothing, because it cannot make the proof.
USB, LAN, WAN and the relay are carriers in an order of preference, never part of the protocol.

## 1. The laws

Carried over from Photon's bridge, where each was learned in the field.

0. **Members only.** Both ends are current members of one fleet that the chain has not locked out. A locked-out device, a proxy, a friend and a group are never on either end. ("Locked out" is the chain's word, a revoke; a host with nobody attested on it, which ferros also calls locked, is still a host.)
1. **Passless.** Membership of the current epoch is the credential. No request ever carries a password, a PIN or a token.
2. **The host decides what it offers.** A verb is offered because the host holds it in its table, set on that device and never synced from another. A member can use what a host offers; it can never widen it.
3. **A request exists or it does not.** There is no grammar to parse and no partial match: a request is 256 bits that either name a row of the host's table for this session and this count, or name nothing. Every miss has one answer.
4. **One list.** Every verb is a line of one table in this crate (`bridge::VERBS`), or of one table an app registers under its own domain. Nothing ad hoc: what is not in a list does not exist, and exploration goes thru the shell verb, which a host offers only by its own switch.
5. **Typed, never text.** A verb's identity is the hash of its definition (domain, name, what it takes, what it answers). Renaming a verb or changing its argument makes another verb; no stored or replayed request can come to mean something new.
6. **Ephemeral.** A session's keys live as long as the session. Nothing a bridge carries is kept unless a verb's own job is to land it (a file, a kist).
7. **No identity verbs.** No verb adds, removes, locks, releases or signs as the identity. Those have their own ceremonies.
8. **Edges, not timers.** A session ends when either end drops it or the operator's attest ends (it can no longer sign). Nothing expires on a clock.

## 2. The session

Two messages, each a complete VSF document.

**Hello (operator → host).** The fleet (`handle_proof`), the operator's device key, a fresh X25519 public key made for this session, and two egg lists over one digest:
- the **device eggs**, by the operator's device bundle: which device this is;
- the **epoch eggs**, by the fleet's epoch bundle (`pq::epoch_bundle(fleet_key)`): that it holds the current fleet key, so someone is attested on it now and the fleet has not locked it out.

The digest is `BLAKE3(domain ‖ handle_proof ‖ operator device key ‖ host device key ‖ operator session key)`.
It names the host, so a captured hello is useless at another host; it names the fleet, so it is useless in another fleet; it names a key whose secret half only the operator holds, so a relayed or replayed hello opens nothing.

**Welcome (host → operator).** A fresh X25519 public key of the host's, and the host's device eggs over `BLAKE3(domain ‖ hello digest ‖ host session key)`.

**The host's checks, in order** (it needs no session of its own, only public data: the fleet's chain and the fan-out header's epoch bundle, which its embedding fetches or caches):
1. the chain folds, and the host itself is a current member (else the hello names a foreign fleet);
2. the operator is a current member and the chain has not locked it;
3. the device eggs verify against the bundle the chain records for the operator, at the fleet's scheme floor;
4. the epoch eggs verify against the fan-out header's epoch bundle.

**The operator's checks:** the host is a current, unlocked member of its own chain, and the host's eggs verify against the bundle the chain records for it.

**The keys.** Both ends compute the X25519 shared secret of the two session keys and derive, each under its own domain and bound to both digests: a **request key**, an **answer key**, and a **blob key**.
Both session secrets are dropped when the keys are derived, so a device key learned later opens no past session.

Freshness has no timestamp and no window: it is the two fresh keys.

**A host that holds nothing.** A device nobody is attested on may hold neither the chain nor the fan-out and be able to fetch neither (ferros keeps both sealed while locked). The operator then sends them in the hello (`hello_carrying`): the chain, and the fan-out document as its rotating member signed it. The host reads them (`carried`), holds them to what it kept from its last attest (ferros's anchor: the chain's genesis, a head at least as far along, a fan-out revision at least as new), checks the fan-out's signature against the chain (`verified_fanout`), and only then takes its epoch bundle to `welcome`. Carried is never trusted for being carried. A host that has its own chain and fan-out ignores what a hello carries.

## 3. A verb

One line of a table:

| Part | Meaning |
|---|---|
| domain | whose list the verb is in: `fgtw` for the fleet's own, an app's name for an app's |
| name | the verb's name, ASCII, for people and logs |
| takes | nothing, or one argument (a blob) |
| answers | nothing, a 256-bit value, or a blob |
| default | whether a host offers it before anyone has touched its switches |

Its **identity** is `BLAKE3-derive("fgtw bridge verb v0", x(domain) ‖ x(name) ‖ takes ‖ answers)`, each word as its VSF text value (`x`, which carries its own length): 256 bits, the same on every device, fixed for as long as the line reads the same.

The fleet's list (`bridge::VERBS`) today:

| Name | Takes | Answers | Default |
|---|---|---|---|
| `offers` | nothing | blob: the identities the host offers this operator | on |
| `log` | nothing | blob: the device's log | on |
| `restart` | nothing | nothing | on |
| `update` | blob: a release | nothing | on |
| `stow` | blob: a kist's capsule | nothing | on |
| `shell.run` | blob: a command line | blob: its output | off |
| `shell.signal` | blob: a signal | nothing | off |
| `shell.reset` | nothing | nothing | off |
| `land` | blob: a file with its name | value: the hash of what landed | off |
| `where` | blob: a device's key | blob: where it can be reached | on |
| `console` | nothing | blob: what the device has printed since it started | on |
| `screen` | nothing | blob: what its screen shows now, one VSF picture | on |
| `facts` | nothing | blob: what it runs, its uptime, battery and links | on |
| `sources` | nothing | blob: its entropy sources and the measured worth of each | on |

`update` and `stow` are placeholders: ferros does each in pieces (the release offered, what the device lacks answered, the pieces, one commit) and will restate them as lines of this same list.

An app adds its own list under its own domain (Photon's messenger verbs are Photon's, not the fleet's); the host's table is the lists it holds, less what its switches turn off.

## 4. A request, and its answer

**The request is 256 bits:** `BLAKE3-keyed(request key, count ‖ verb identity ‖ argument name)`.
- `count` starts at zero and goes up by one per request. The host answers only the count it expects, so a request cannot be replayed, reordered or sent twice.
- `argument name` is zero for a verb that takes nothing; else it is `BLAKE3-keyed(blob key, count ‖ the argument's bytes)`, sent beside the request, and the argument itself travels sealed (below). The host acts once it holds the blob that name fits.

The host does not parse the request. For each verb in its table it computes what that verb's request would be at this count with this argument name, and compares. One of them matches, or none does.

**The answer is 256 bits and a value:** `BLAKE3-keyed(answer key, count ‖ verdict ‖ value)` and the 256-bit `value` beside it.
The verdicts are `done`, `failed` (the verb exists and ran and did not succeed) and `nothing` (no such request).
The operator tries the three: an answer is one of them or it is noise.
`value` is the verb's own 256 bits, or the name of an answer blob, or zero.

**Every miss is `nothing`:** a verb the host does not hold, a verb it holds and has switched off, a wrong count, a wrong session, an argument name with no verb to take it. From outside they are one answer.

**One request in flight, and no resynchronising.** The operator asks, waits for the answer, asks again. If an answer is lost the two counts stand apart (the host used the count, the operator never saw it): the session is dropped and a new one opened, never repaired. A session is cheap; a count that could be talked back into step would be a replay door.

**Blobs** are sealed with XChaCha20-Poly1305 under the blob key, the nonce made from the direction and the count, and carried by whatever the carrier has for large things (Photon Transport today).
A blob's name is keyed, so it says nothing about its bytes to anyone outside the session, not even that two sessions sent the same command.

**On the wire** a request is one complete VSF document holding the 256 bits and, for a verb that takes one, the argument's name; an answer is one holding its 256 bits and the value. The carrier is told nothing else.

## 5. What the embedding does

The module is pure logic: it makes and checks documents and holds a session's keys and count. It opens no socket and reads no clock.

| The embedding | Brings |
|---|---|
| ferros's identity service | the device key, the chain and fan-out header it holds, its table and switches, the carriers `ip` gives it |
| Photon (desktop, Android) | the same from its vault, Photon Transport and the relay as carriers, and its own verb list beside the fleet's |
| RustDesk | its screen verbs as a list of its own; its handshake is this one's ancestor and can become this one |
| a command line on the same device | the same requests over a local socket only its owner can open; while the device is attested, what it asks is asked as the person |

**The embedding's duty at a lock.** Requests are not signed one by one; the session's keys are the authority once it is open. So the edge that ends an operator's attest (the same edge that wipes its fleet key) must drop every bridge session it holds, as operator and as host: the keys are overwritten when the session is dropped (`Drop`), and a session kept across a lock would let a locked device keep asking. ferros's identity service owes this at its lock; Photon at its sign-out, its self-lock and its shred.

## 5a. The carrier's documents (built 2026-12-27)

Besides the session's four, a carrier moves two more, each a complete VSF document; `bridge::carries(bytes)` tells the six apart.

**`session_blob`: one piece of a sealed blob.** An argument or an answer travels sealed (section 4), cut into pieces of at most 2^16 sealed bytes (`blob_pieces`). A piece carries the request's count `n`, the way `w` (0 an argument, 1 an answer), its offset `o`, the blob's total sealed length `t`, and its bytes `b`. A piece names its blob by count and way; there is no other id. The receiver (`Incoming`) takes pieces in any order, holds nothing the first piece's total does not cover, never more than its embedding allows, and has the blob once the pieces run back to back from zero to the total. Pieces and the document that names their blob (the request, or the answer) arrive in either order.

**`session_refused`: the host says why** it opened no session or took no request (`Why`: nobody attested there, remote control off there, not a member, locked out, no session, and the session's own refusals). Unsigned advice for the person at the operator; nothing is decided on it.

These are the names and fields ferros's fleet session put on the wire first (section 7, item 0), adopted here so one reader serves both. ferros's `session_who` and `session_here` (which device is on this cable) are not adopted: a carrier that knows which device it reached needs neither.

**How the documents travel is the embedding's.** ferros sends each as it is over Photon Transport to the device's port, keyed by the sender's address. Photon wraps each in one device-signed frame (`fleet_bridge`), because its paths include the relay, where a document arrives with no address to key on; the envelope says which sibling sent it and proves nothing the session does not prove again. Photon's operator speaks both: it sends its hello enveloped and bare at once, and uses for the session whichever way the welcome came back (photon docs/headless-cli.md, "A ferros device"). Photon's host reads the envelope only.

## 5b. The local door (built 2026-12-27)

A program on the same computer asks the attest's holder to be the operator for it, on the socket `socket_at` names, which answers its own user only.

- `bridge_devices` → `bridge_devices_are` and one `bridge_device` a device: its key, the name its person gave it, whether it is this computer, whether the holder has heard from it.
- `bridge_do` (the host's key, the verb's identity, the argument if the verb takes one, and `fresh`) → `bridge_did` (how it went, the verb's 256 bits, the answer blob).

The holder answers only while someone is attested and device remote control is on. It keeps one session a host, asks one request at a time and queues the rest. `fresh` drops the session and whatever waited on it and opens another: the way out of a request whose answer never came, since a session is never repaired. `Did` is the host's verdict, or the host's refusal, or why this computer could not ask.

The program holds nothing: no handle, no key, no session. (The other way to ride an attest, `bridge_sign`, hands a signed hello to a program that then holds the session and carries it itself; ferros's bridge tool uses it.)

**The shell verb's blobs.** `shell.run` takes the command line as UTF-8 and answers a `shell_ran` document: the shell's status for the command, the directory the shell stands in after it, everything the command wrote, and whether the host cut the output.

## 6. Not built yet

0. A field run of Photon's operator against a ferros host: built 2026-12-27, never run; whether Photon Transport and ferros's copy of it carry these documents between them is not known.
1. The rest of the host: `land`, `shell.signal`, `update`, `stow`, `where` over a session; per-verb switches (Photon has the one switch for everything).
2. Streams: a verb whose answer keeps coming (a shell's output while it runs, a screen). The request opens it and names the stream; the stream is the carrier's.
3. Photon's bridge moved onto this from its conversation rows (a dated pin for the old rows, or a flag day).
4. The locked far device (ferros FLEET-SESSION.md's anchor and locked mode).

## 7. Asked for by ferros, the owner's to decide (2026-12-08)

The first slice of ferros's fleet session is built on this module (ferros docs/FLEET-SESSION.md, "The first slice" and "The WAN"). It produced these requests. Each one changes the verb list or what goes on the wire, so none is taken here without the owner's word; ferros works around each for now.

0. **The carrier binding.** ferros wraps the session in four sections of its own: `session_blob` (a sealed blob in pieces), `session_refused`, `session_who`, `session_here`. Asked: adopt them here as the carrier binding of §6.0, or bless them as ferros's. Adopting means Photon's carrier uses the same four names. **Taken 2026-12-27 for the first two** (section 5a), on the owner's word to build the bridge as its user would have it; `session_who` and `session_here` stay ferros's.
1. **Verbs outside the list.** **Decided 2026-12-27 (owner: "I'd put the verbs in fgtw"): `console`, `screen`, `facts` and `sources` are lines of `VERBS`; ferros moves its rows off its own domain, which changes their identities once.** As asked: ferros wants `console`, `screen` and `facts`. Asked: add them to `VERBS`, or allow a per-OS verb domain ("ferros") beside the fleet's. §0's rule is one list; a per-OS domain is an exception to it and should be stated as one.
2. **A key as an argument.** A verb row that takes a key as a sealed blob, for the person's sealed things. The owner's direction (2026-12-08): that key travels "thru our regular Photon protocol", the device-to-device bridge Photon already has, and no new transport.
3. **What a punch probe's signature covers.** Today each app decides. Asked: fgtw owns the digest, as it owns `hello_digest`.

Taken without a decision, since they change no behaviour: the four section names are public (`HELLO`, `WELCOME`, `ASK`, `ANSWER`) with `kind(bytes)` to tell which one a document is, and `roots` gives the one function from a typed handle to the identity roots (IDENTITY.md replaces it in one place).
Left for their own pass: `traverse::session` taking time as an argument so it builds without std (Photon's traversal rides on it, so it wants a field check), and a plain relay endpoint on fgtw.org (the worker's, and a deploy).

## 8. The command line rules (2026-12-30)

The owner agreed these with the ferros session on 2026-12-30 ("Deal" on the list, then "Agreed on the CLI rules, send it, build it!"); they reached this file relayed by that session, and the wording of rules 3 to 12 is its proposal as he agreed it.
The owner, 2026-12-09: "When you go into the settings for that device and enable CLI access, you can then from any attested machine of yours in the world, ideally over USB cuz faster, but do anything you want except for remove/add that device from a fleet."
They bind every command surface between a person's attested machines: the bridge's verbs, an embedding's local door (section 5b), and whatever an app adds under its own domain.
The text lives here once. Each receiver enforces it in its own code: ferros for a ferros device, Photon for a machine running Photon. A sender is never trusted to enforce anything; it may refuse early as a courtesy.

0. **The device's own switch.** The switch in that device's settings enables the command line; attestation alone lets nobody in.
1. **The same person's attested machines only**, over any carrier.
2. **No adding or removing that device from a fleet.**
3. **No handle in a command**: never an argument, a pipe or an environment variable. Anything that needs one asks on the device's glass. This covers minting, joining and recovery.
4. **The switch is turned on only on the glass.** Turning it off from the command line is fine.
5. **Nothing that removes the person's way back in**: no verb locks the bootloader, wipes the vault, renews the device secret, or starts Android without the existing gate. Those stay on the glass. (Open: this may be too broad for the bench; which of them a development build still reaches is the owner's to say, verb by verb.)
6. **No signing with a held key.** A command may carry something already signed; it never has the device or the host sign with the ferros key or a developer key on its own.
7. **No answering for the person.** A permission question, a stow offer or a fleet question is answered on the glass; a command may show that one waits.
8. **Keys never leave.** No verb exports a private key, the ira, the wairua or a kist's sealed data in the clear. Sealed exports are fine.
9. **Every command is on the record.** The device's kept log gets a line naming the verb and which machine sent it.
10. **A refusal says why.** No silent failure, and no fallback to a weaker path.
11. **VSF both ways.** Requests and replies are complete VSF documents; the device parses no text grammar. Text is only what the host prints.
12. **Reading is unrestricted; a change is one command, one effect**, with nothing chained onto it silently.

How they sit with the laws of section 1: rules 0 and 1 are laws 2 and 0, rule 2 and rule 3 sharpen law 7, rule 11 is laws 3 and 5.
Rules 2 to 8 name things no verb does, and `VERBS` holds no such verb today, so there is no typed list of forbidden verbs to keep: a thing that is not a line of a list does not exist (law 4). The rules are the test every new line is read against.
### The shell is the stated exception (owner, 2026-12-30: "Agreed.")

`shell.run`, `shell.signal` and `shell.reset` hand the operator the host's user account, and no receiver can hold an arbitrary command to rules 4 to 8 by reading it. So the shell is not policed; it is switched, shown and recorded.

0. **Its own switch.** A host offers the shell verbs only by a switch of their own, apart from the switch for every other verb: off on a new device, turned on only on the glass with the handle typed, and only while the first switch is on. With it off they are not lines of the host's table and a request for one names nothing (law 2, law 3).
1. **Held at the act.** Rules 2 to 8 bind verbs. For the shell they are held where the thing is done: whatever the rules forbid must ask on the glass at the thing itself, as every handle-gated act does.
2. **What the account can do anyway is said plainly.** A shell as the person's user can delete the vault's files and read a key that sits on that machine's disk. Turning the shell on for a device is trusting every other attested machine with that account, and the switch's own words on the glass say so.
3. **The record carries the command.** Rule 9's line for a shell request holds the command itself and the status it ended with, beside which machine sent it.
4. **Rule 12 exempts it by name.** One command, one effect cannot hold for a shell. The counterweight: whatever has a known shape becomes a verb of its own, and the shell is for exploration (law 4).
5. **The glass shows it.** While a sibling has a shell running on a device, that device shows whose it is, and the mark goes when the shell does.
6. **No grant includes it by default.** A program working for the person (an agent that reads their messages reads other people's words) holds no shell on their other devices unless the person turned that device's shell switch on themselves.

As built in Photon (2026-12-30): the switch is `bridge.shell_verbs` (device-local, never synced), it gates the shell on both of Photon's bridges and root for remote commands, turning either switch off ends the shells then open, and the mark is a line on the Security page with a toast at a shell's first command. A mark on the front page is not built.
A production ferros device may offer no shell verbs at all; that is ferros's to say.

