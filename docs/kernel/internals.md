# Kernel module internals

This page describes implementation details for module developers and
operators. These are not application APIs. The public contract is
`library/include/lindivert.h`; module internals are private and versioned
separately.

## Device and handle lifecycle

The module registers a misc character device named `lindivert`, producing
`/dev/lindivert` with mode `0600`. An opened file is one handle and captures
the opener's network namespace. Opening checks `CAP_NET_ADMIN` in that
namespace.

At a high level, the library drives this private lifecycle:

1. Open a file descriptor and negotiate ABI version.
2. `OPEN` allocates the ring and chooses hold mode, hooks, priority and limits.
3. Install a verified filter program.
4. `START` registers the Netfilter hooks.
5. Receive ring entries, submit verdicts, query parameters or inject packets.
6. `STOP` unregisters hooks; close flushes held packets and frees resources.

The module serializes control operations per handle. Hook callbacks can run
concurrently on multiple CPUs; packet counters are per-CPU to avoid an atomic
operation for each packet.

## Netfilter path

The module registers IPv4 `LOCAL_IN`, `FORWARD`, and `LOCAL_OUT` hooks in the
handle's network namespace. A verified program evaluates packet fields and
metadata. Non-matches are accepted. Sniff matches are copied into the ring
and accepted. Hold matches are copied and retained; a later verdict continues
through hooks after the holding hook and then the original continuation.

Lindivert does not use `nf_reinject()` because that mechanism requires the
packet to have passed through the system's NFQUEUE handler. Lindivert retains
the original `skb` and its hook state, and explicitly resumes it through the
remaining hook chain.

With more than one holding hook, a release mark prevents a resumed loopback
packet from being held again at a second hook. A handle receives a unique bit
from the configured release-mark pool if one is available. Packets carrying
that bit skip the handle's hooks.

## Ring and user mapping

The module allocates a zeroed, page-aligned shared ring. Packet slots and the
producer header are mapped read-only to user space. A separate consumer page
is writable so the library can publish the consumer position. The producer
publishes slot contents before advancing its sequence; the consumer acquires
that sequence before reading.

The ring is bounded. If it is full, matched packets pass through and
`dropped_full` increments. Packet bytes begin at the network-layer IP header.
Each slot records original length, captured length, timestamp, interface
indices, hook, held/truncated flags and packet ID. The public library exposes
these fields without exposing the private slot layout.

Wakeups can be batched using module parameters. The poll method reports
readability when the ring is nonempty and hangup after receive shutdown.

## Held packets and fail-open behavior

Held packets are indexed by a 64-bit ID in an xarray. A per-handle timeout
resumes packets that receive no verdict before their deadline. Stop and close
flush held packets while the hook remains registered, then unregister hooks
and wait for in-flight callbacks before freeing the ring or handle. Send
shutdown flushes current packets and stops future holding, while receive
observations can continue.

The module enforces a held-packet limit. If a packet cannot be held safely or
the resource limit is reached, it is accepted unheld and counted in
`pass_unsupported` or `pass_limit`. Device disappearance and resume failures
have separate counters. A modified resume may be dropped if the replacement
cannot be applied or routed; this is reported by `mod_dropped`.

## Filter VM and private ABI

The user-space compiler lowers the filter language into forward-only VM
instructions. The kernel verifies instructions, jumps, set descriptors,
reserved fields and resource limits before installing a program. Packet
fields are read from a bounded prefix, so a filter cannot cause unbounded
packet parsing or arbitrary memory access.

The private ABI is versioned independently from the public C API. ABI version
1 fixes structure sizes, ioctl numbers, constants and reserved-field rules.
The library refuses to open against an incompatible version. Do not write
applications against `module/include/lindivert_abi.h` or the mmap layout;
those are shared only between the matching library and module.

For filter limits and semantics see [filter language](../concepts/filters.md);
for runtime controls see [module parameters](parameters.md).
