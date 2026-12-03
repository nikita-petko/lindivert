# Types and flags

The authoritative declarations are in `library/include/lindivert.h`. Public
structures contain fixed-width integer fields; packet byte buffers are
separate caller-owned storage.

## Open options

`struct lindivert_open_options`:

| Field | Meaning |
|---|---|
| `flags` | `LINDIVERT_FLAG_*` open flags |
| `priority` | Hook-chain priority; higher values run earlier |
| `slots` | Ring slot count; zero selects 2048 |
| `slot_bytes` | Bytes per slot; zero selects 4096 |
| `hold_ms` | Per-packet hold timeout in milliseconds; zero uses module default |
| `max_held` | Maximum held packets; zero uses module default |

`LINDIVERT_FLAG_SNIFF` selects copy-and-pass mode. Without it, matching
packets are held. `LINDIVERT_FLAG_FORWARD_ONLY` selects the forward hook;
`LINDIVERT_FLAG_INCLUDE_FORWARD` combines forwarding with default local input
and output hooks. Those layer flags are mutually exclusive.
`LINDIVERT_FLAG_RECV_BLOCK` only changes empty-ring receive behavior.

## Packet metadata

`struct lindivert_packet` describes one ring entry:

| Field | Meaning |
|---|---|
| `id` | Held-packet identifier for verdict calls |
| `timestamp_ns` | Capture timestamp in nanoseconds |
| `length` | Original packet length |
| `captured_length` | Bytes available in the ring entry |
| `ifindex_in`, `ifindex_out` | Input/output interface indices, or zero when absent |
| `flags` | `LINDIVERT_PACKET_F_TRUNCATED` and/or `LINDIVERT_PACKET_F_HELD` |
| `hook` | `LINDIVERT_HOOK_LOCAL_IN`, `LINDIVERT_HOOK_FORWARD`, or `LINDIVERT_HOOK_LOCAL_OUT` |

The ID is only useful for a packet carrying the held flag. IDs can cease to
refer to a held packet after a verdict, timeout, shutdown, stop, or close.

`struct lindivert_verdict_item` carries an `id`, an action, optional modified
packet bytes, byte length, checksum flags, and a per-item `status`. The bytes
are borrowed for the duration of `lindivert_verdict_batch()`. Use
`LINDIVERT_ACTION_RESUME`, `LINDIVERT_ACTION_RESUME_MODIFIED`, or
`LINDIVERT_ACTION_DROP`.

## Other public structures

| Structure | Fields and use |
|---|---|
| `lindivert_filter_error` | `position` is a zero-based byte offset; `message` is a bounded, null-terminated diagnostic |
| `lindivert_parsed_packet` | Packet length, IP header length, transport offset/length, IP version, protocol, and parser flags |
| `lindivert_stats` | Counters for seen/matched/copied packets, overflow/truncation, held/verdict/timeout/flush events, modifications, injection and current `held_now` |

`lindivert_stats` counters:

| Field | Meaning |
|---|---|
| `seen`, `matched` | Packets reaching a hook and packets matching the filter |
| `copied`, `truncated`, `dropped_full` | Ring publications, short captures, and matches passed because the ring was full |
| `wakeups` | Reader wake-up calls; not a packet count |
| `held`, `resumed`, `verdict_dropped`, `expired`, `flushed` | Held packets and their terminal verdict, timeout, or shutdown/stop/close outcome |
| `dev_dropped`, `resume_lost` | Held packets dropped when a device disappeared or the hook chain could not be resumed |
| `pass_unsupported`, `pass_limit` | Matches passed without holding due to unsupported packet state or resource limits |
| `held_now` | Current held-packet gauge |
| `modified`, `mod_dropped`, `ct_detached` | Modified resumes, failures that dropped a modified packet, and conntrack detachment after tuple change |
| `injected`, `inject_failed` | Successful injections and failed injection attempts |

The parser flags are `LINDIVERT_PARSE_F_FRAGMENTED` and
`LINDIVERT_PARSE_F_HAS_TRANSPORT`. Checksum flags are
`LINDIVERT_CHECKSUM_CALC_IP` and `LINDIVERT_CHECKSUM_CALC_L4`.

## Parameters

`enum lindivert_param` selects values for `lindivert_getparam()` and
`lindivert_setparam()`:

| Parameter | Meaning |
|---|---|
| `LINDIVERT_PARAM_QUEUE_LENGTH` | Ring slots |
| `LINDIVERT_PARAM_QUEUE_TIME` | Hold timeout in milliseconds |
| `LINDIVERT_PARAM_QUEUE_SIZE` | Total ring payload capacity in bytes |
| `LINDIVERT_PARAM_MAX_HELD` | Maximum simultaneously held packets |
| `LINDIVERT_PARAM_HOLD_MODE` | Sniff or hold mode |
| `LINDIVERT_PARAM_OVERFLOW` | Current overflow policy |
| `LINDIVERT_PARAM_ONCLOSE` | Current close policy |
| `LINDIVERT_PARAM_VERSION` | Module ABI version |

Only queue time and maximum held count are currently writable. The current
overflow and on-close policy values are pass-through.
