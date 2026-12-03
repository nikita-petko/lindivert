# Handles and packet I/O

## Open and close

```c
struct lindivert_open_options options = {0};
struct lindivert_filter_error error = {0};
struct lindivert_handle *handle;

options.flags = LINDIVERT_FLAG_SNIFF;
handle = lindivert_open("tcp.DstPort == 443", &options, &error);
if (handle == NULL) {
    /* errno describes system/device failure; error describes filter input */
}
```

Zero `slots` and `slot_bytes` select defaults of 2048 slots and 4096 bytes per
slot. `priority`, `hold_ms`, and `max_held` configure the handle; zero timeout
and hold limit use module defaults. `lindivert_get_hooks()` reports the
selected hook mask.

`lindivert_close()` stops the handle, flushes held packets, releases mappings
and closes the owned descriptor. It is safe on a null pointer. Keep the handle
alive for all calls using it.

`lindivert_fd()` returns the borrowed pollable descriptor. It is valid only
until `lindivert_close()`. Use `poll()` or `epoll` to wait for readiness; do
not read from or close the descriptor yourself.

## Receive

```c
int rc = lindivert_receive(handle, buffer, sizeof(buffer), &length, &packet);
```

The call copies one ring entry into `buffer`, fills `length` and `packet`, and
consumes that slot. It returns `0` on success; a non-empty packet has
`*length > 0`. After receive shutdown and draining, it also returns `0`, but
with `*length == 0`. With default nonblocking behavior, an empty ring returns
`-1`/`EAGAIN`. With `LINDIVERT_FLAG_RECV_BLOCK`, an empty ring waits
interruptibly: a signal returns `-1`/`EINTR`.

If `capacity` is smaller than the entry's captured length, receive still
consumes the slot, writes metadata and the required captured length, copies no
bytes, and returns `-1`/`EMSGSIZE`. This prevents a permanently blocked ring;
the application must decide what to do with the packet.

`packet.length` is the original packet length; `packet.captured_length` is the
number of bytes copied into the ring. Check `packet.flags` for truncation and
hold status before using packet bytes.

## Verdicts

Sniff-mode packets continue immediately and do not require a verdict. In hold
mode, a packet with `LINDIVERT_PACKET_F_HELD` is pending until resumed,
modified, or dropped. A pending ID can expire, be flushed by shutdown/close,
or be resolved concurrently; a late verdict can fail with `ENOENT`.

```c
lindivert_resume(handle, packet.id);
lindivert_drop(handle, packet.id);
lindivert_resume_modified(handle, packet.id, bytes, length, checksum_flags);
```

`lindivert_verdict_batch()` submits 1 through
`LINDIVERT_MAX_VERDICT_BATCH` items. It reports per-item errors in each
`status`; a transport/validation failure returns `-1` and leaves item statuses
unchanged. Single-item helpers return `-1` with either transport or item
failure in `errno`.

Modified resume accepts a complete IPv4 packet. The supplied bytes are
borrowed for the duration of the call and are not changed. Specify checksum
recalculation with `LINDIVERT_CHECKSUM_CALC_IP` and/or
`LINDIVERT_CHECKSUM_CALC_L4`. A failed modification can drop the packet; see
the `mod_dropped` counter and [module internals](../kernel/internals.md).

## Shutdown

`lindivert_shutdown(handle, how)` permanently disables one or both directions:

- `LINDIVERT_SHUTDOWN_RECV` stops future ring publications. Existing ring
  entries can be drained. Blocked receivers wake; after the ring empties,
  receive returns zero and poll reports hangup.
- `LINDIVERT_SHUTDOWN_SEND` disables verdicts and injection (`ESHUTDOWN`),
  resumes currently held packets, and prevents future matches from being
  held. Receive can continue in unheld observation mode.
- `LINDIVERT_SHUTDOWN_BOTH` combines both flags.

Shutdown is idempotent and permanent for the handle. Unknown bits and zero
fail with `EINVAL`.

## Parameters and statistics

`lindivert_getparam()` reads queue length/size, hold timeout, maximum held
count, hold mode, overflow/close policy, and ABI version. The current
overflow and close policies are pass-through. `lindivert_setparam()` supports
only queue timeout (1–600000 ms) and maximum held count (1–65536). Changes to
the timeout affect packets held after the call; already-held packets retain
their deadline. Lowering the held limit does not flush existing packets.

`lindivert_get_stats()` returns cumulative counters and `held_now`, the
current held-packet gauge. Snapshots can be approximate because packet
processing continues while per-CPU counters are summed. Counter definitions
are in `struct lindivert_stats` in `lindivert.h` and the
[full specification](../specification.md).
