# What an Amon network relay records

This document is an inventory, not a promise. Every claim below was checked
against the source in `crypto-gotham-relay/`. If you find a divergence, that is
a bug and we want the issue.

The point of writing it down is simple: an operator who does not know what their
machine stores cannot answer honestly when someone asks, and cannot judge what a
seizure of that machine would expose.

---

## The short version

At the default log level, a relay records **no user IP addresses** and **no
message content**. What it holds that matters is the mailbox: sealed envelopes
waiting to be collected, on disk, for up to 7 days. It also keeps two small
files, readable by their owner only, so that a restart does not weaken it: its
replay-protection set — opaque per-packet MACs, each with the hour it passed,
for one day at most — and the addresses of the other relays it reached in the
last 7 days, each with the day. See "Replay protection" and "Known relays"
below for exactly what those files do and do not say.

## Logs

Default verbosity is `info` (`RUST_LOG`, `crypto-gotham-relay/src/main.rs:67`).

At that level the relay emits operational lines: counters of packets forwarded
and dropped, and the reason for each drop (`bad MAC`, `malformed`,
`rate limited`, `replay`, `self-loop`), plus enrollment and connection-limit
events. None of these carry a user identity or an IP address.

At that level no line holds an IP address or a key, of a user or of a relay. An
authority is named by its position in the `--authority-url` options of the
relay. An earlier version of this document listed two relay identifiers that
appeared in rendezvous mode: they are no longer written.

**Raising the level is not neutral.** `RUST_LOG=debug` or `trace` will emit
substantially more, and you should assume it becomes identifying. Do not run a
production relay above `info` unless you are debugging, and lower it again
afterwards.

**On the hosts the fleet scripts maintain** (`upgrade-fleet.sh`,
`upgrade-authority.sh`, `install-turn.sh`), relays, authorities and coturn write
to a journal of their own, `amon`, held **in memory only**: 48 hours at most,
gone at a reboot. Read it with `journalctl --namespace=amon -u <unit>`. The logs
written to disk before stay there until the operator erases them
(`infra/scripts/journal-memory.sh erase`).

**A relay installed by `install-relay.sh`** writes to `/var/log/gotham/`, rotated
by the settings of the installer. Any other install logs to the systemd journal,
so retention is whatever the host is configured for: check
`journalctl --disk-usage` and `journald.conf`, and set `MaxRetentionSec` there if
you want the lines gone quickly.

## Mailbox contents

If your relay runs with the mailbox enabled, it stores **sealed envelopes** for
recipients who are not currently online.

- The envelopes are encrypted. Your relay cannot read them.
- A message is kept **7 days at most**, whatever lifetime the sender asks for
  (`DEFAULT_MAX_TTL_SECS`, `crypto-gotham/src/mailbox.rs`).
- The mailbox is **persisted to disk** so a restart does not lose messages
  (`main.rs:394`, "loaded mailbox snapshot from disk"). It survives reboots. It
  is on your filesystem.
- Fetching requires a possession proof; a bad proof is refused and logged.

What this means concretely: a machine seized today holds **up to 7 days** of
encrypted envelopes, plus the
mailbox identifiers they are filed under. The content is not readable. The
identifiers and the timing are metadata, and we do not pretend otherwise.

Be concrete about what that metadata is worth to whoever holds the disk,
because "identifier" sounds more anonymous than it is. A mailbox id is derived
from the recipient's public key, and that key travels in every invitation and
every contact card. So an investigator who already has a person's contact card
can compute their mailbox id and show that this person received mail on this
relay, and when. It does not reveal who wrote to them, or what was said. It
does place a named individual on your machine at given times.

**There is no flag to shorten this.** The 7-day lifetime is
compiled in (`MailboxPolicy::default()`); the relay exposes `--mailbox`,
`--mailbox-store` and `--allow-unauthenticated-mailbox-fetch`, and nothing that
tunes the lifetime. We would rather say so than let you search for an option
that is not there.

Your two real levers are:

- **Omit `--mailbox-store`.** The mailbox then lives in memory only. It still
  works, and a reboot wipes it — nothing survives on your filesystem. The
  trade-off is stated in the flag's own help: messages held for offline peers
  are lost on restart.
- **Omit `--mailbox` entirely.** See the last section.

## Replay protection

The relay keeps a bounded, time-limited set of recently seen packet identifiers
to reject replays (`replay.rs`). Each entry is the packet's 16-byte per-hop MAC
and when it was seen: to the second in memory, to the hour, rounded up, on disk.
Nothing else: no address, no size, no next hop, no content. Entries expire after
`--replay-ttl-secs` (86400 by default, one day), or sooner when `--replay-size`
newer packets have passed: the oldest leaves first, and a full set never refuses
a new packet.

**As of this version the installers keep that set on disk**, at
`--replay-cache-path` (`/opt/gotham/state/replay.bin` on Linux). This is a
security change, not a logging one, and it is worth being precise about both
halves.

Why it exists: the set used to live only in memory, so every restart — an
upgrade, a reboot, a crash — forgot every packet the relay had seen. A packet
captured before the restart and replayed after it was accepted as new. Replay
detection that stops working across restarts is not replay detection, and the
restarts are not something an attacker has to cause; they happen on their own.

What the file is, and is not: it is a list of opaque 16-byte values, each with
the hour it passed, covering at most the last day, owner-only (`0600`), written
atomically at most every ten minutes and at shutdown, and read once at start. It
does record that *some* packet passed through this relay in a given hour. It does
not record whose, from where, or to where — the MAC is not linkable to a sender,
a recipient or a message by anyone who does not already hold the packet. On a
seized machine it says "this relay carried traffic in these hours", which the
fact of running a relay already says.

If you would rather hold nothing at all at rest, drop `--replay-cache-path`
from the service definition. The relay then logs, once at start, that its
replay protection will not survive a restart. That is the trade you are
making, and it is yours to make.

## Known relays

A relay limits how often it dials an address that has never answered as a relay,
so it remembers those that have (`pool/next_hops.rs`): 7 days, 1024 at most, 4
per host. With `--replay-cache-path` the list is also written beside the replay
set, in a second file whose name ends in `.hops`, owner-only: one address and one
day per line, nothing finer. Without it, a relay that has just restarted could be
kept from the other relays by a flood of packets that name false addresses.

These are the addresses of relays, or of any server that a packet or a reply
block made this relay reach, and most of them are in the public directory
already. The address of an app is not among them: a relay does not dial apps,
whose replies come down a tunnel that they opened themselves.

## What we deliberately do not do

- No per-user records, accounts, or persistent identifiers of people.
- No connection log with source addresses.
- No content storage in readable form, anywhere, at any point.

## If you want less

You can run a relay with the mailbox disabled. It will still forward traffic and
still be useful, and it will hold nothing at rest beyond its own keys, the
replay set and the known relays described above — drop `--replay-cache-path` too
and it is the keys alone. If storing other people's encrypted mail on your disk is not something
you are comfortable with, this is the honest option and nobody will think less
of you for it.

A middle path, if you do want to help offline delivery: keep `--mailbox` and
drop `--mailbox-store`. The mailbox is then memory-only — useful while your
relay is up, gone on reboot, never written to your disk.

---

*Checked against the source of 0.12.4 on 2026-12-23. If you find a divergence,
that is a bug and we want the issue.*
