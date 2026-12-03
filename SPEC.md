# Lindivert driver and library spec

**Status:** draft, increment 0.7. This document records the module identity and
the current user-space library contract. The remaining packet operations and
their full semantics listed in §8.5 of the lagsw PoC document remain to be
specified before they become stable public API.

## Names and boundary

- Kernel module: `lindivert.ko`, loaded as `lindivert`.
- Character device: `/dev/lindivert`.
- User-space library: `liblindivert`; public C declarations are in
  `library/include/lindivert.h`.
- Applications use the library, not the module's private ioctl numbers, structs,
  mmap layout, or ring. Those details are an internal kernel/library ABI and
  may change only according to its ABI versioning rules.

The current module ABI is version 1. Its private definition is
`module/include/lindivert_abi.h`; the library is responsible for translating
between that ABI and the public API.

## Handle and POSIX conventions

The public handle is opaque and owns its device descriptor and ring mappings.
Use `lindivert_close()` to stop and release it; do not close the descriptor
returned by `lindivert_fd()`. That descriptor is borrowed for `poll`/`epoll`
readiness only and remains valid until the handle is closed.

Status-returning functions return `0` on success and `-1` on failure with
`errno` set; `lindivert_fd()` returns the borrowed descriptor, and
`lindivert_close()` returns no value. The library preserves `errno` from failed
system calls.

## Implemented API: ABI version query

```c
int lindivert_get_abi_version(int fd, uint32_t *version);
```

Queries the running module's ABI version through the supplied Lindivert file
descriptor. On success, returns `0` and writes the version to `*version`. On
failure, returns `-1`; a null `version` pointer fails with `EINVAL`, and errors
from the underlying device query are returned through `errno`. The output is
not modified on failure. The call does not open or close the descriptor.

This is a diagnostic primitive. `lindivert_open()` performs ABI negotiation
itself and reports an incompatible module with `EPROTONOSUPPORT`; ordinary
consumers should not need to query the ABI version directly.

## Implemented API: handle operations

```c
int lindivert_fd(const struct lindivert_handle *handle);
int lindivert_get_hooks(const struct lindivert_handle *handle, uint32_t *hooks);
int lindivert_shutdown(struct lindivert_handle *handle, uint32_t how);
int lindivert_receive(struct lindivert_handle *handle, void *buffer,
                      size_t capacity, size_t *length,
                      struct lindivert_packet *packet);
int lindivert_verdict_batch(struct lindivert_handle *handle,
                            struct lindivert_verdict_item *items,
                            size_t count);
int lindivert_resume(struct lindivert_handle *handle, uint64_t id);
int lindivert_resume_modified(struct lindivert_handle *handle, uint64_t id,
                              const void *packet, uint32_t length,
                              uint32_t flags);
int lindivert_drop(struct lindivert_handle *handle, uint64_t id);
void lindivert_close(struct lindivert_handle *handle);
int lindivert_get_stats(const struct lindivert_handle *handle,
                        struct lindivert_stats *stats);
```

`lindivert_fd()` returns the borrowed pollable descriptor, or `-1` with
`EINVAL` for a null handle. `lindivert_receive()` copies one ring packet and
its metadata, then consumes the ring slot. An empty ring returns `-1` with
`EAGAIN`; this increment's receive primitive is nonblocking, and the planned
open flags that select blocking behavior are not implemented yet. If the
captured packet exceeds `capacity`, the slot is still
consumed, metadata and the required captured length are returned, and the call
fails with `EMSGSIZE`; no packet bytes are copied. This lets a caller apply its
own pass-through or drop policy without stalling the ring.

`lindivert_verdict_batch()` submits 1 through `LINDIVERT_MAX_VERDICT_BATCH`
items. Resume and drop items require only a nonzero packet id; modified-resume
items additionally require packet bytes, a length in the supported range, and
only `LINDIVERT_CHECKSUM_CALC_IP` and/or `LINDIVERT_CHECKSUM_CALC_L4`. The
library translates these into the private verdict ABI. The call returns `0`
when the batch ioctl completes and stores an
individual `status` errno in each item; a transport or validation error returns
`-1`, and the item statuses remain unchanged. The packet data is borrowed only
for the duration of the call.

`lindivert_resume()`, `lindivert_resume_modified()`, and `lindivert_drop()`
are single-item forms. They return `0` on success and `-1` with `errno` set to
either the transport error or that item's status.

`lindivert_close()` stops the handle, lets the module release held packets,
unmaps the ring, and closes the owned descriptor. It is a no-op for a null
handle. `lindivert_get_stats()` copies the current per-handle counters into
the public `lindivert_stats` structure; a null handle or output pointer fails
with `EINVAL`, and the output is unchanged on failure. The public structure
deliberately omits the private ABI's reserved fields.

## Implemented API: shutdown

```c
int lindivert_shutdown(struct lindivert_handle *handle, uint32_t how);
```

`how` is one or a bitwise combination of `LINDIVERT_SHUTDOWN_RECV` and
`LINDIVERT_SHUTDOWN_SEND`; zero and unknown bits fail with `EINVAL`.
`RECV` stops future packet publications but leaves packets already in the ring
available to drain and leaves verdict submission enabled for packets already
held. Once that ring is empty, `lindivert_receive()` returns `0` with
`*length == 0`; `poll`/`epoll` reports hangup, along with readability while
buffered packets remain.

`SEND` disables packet verdicts and injection with `ESHUTDOWN`, resumes all
currently held packets (counted in `flushed`), and stops holding future
matching packets. While receive remains enabled, matching packets are still
copied to the ring as unheld observations. `BOTH` applies both directions.
Shutdown is idempotent and permanent for the lifetime of the handle; calling it
before the handle is started fails with `EINVAL`.

## Implemented API: filter validation and open

```c
int lindivert_validate_filter(const char *filter, uint32_t flags,
                              struct lindivert_filter_error *filter_error);
struct lindivert_handle *lindivert_open(
    const char *filter, const struct lindivert_open_options *options,
    struct lindivert_filter_error *filter_error);
```

`lindivert_validate_filter()` compiles and verifies a filter without opening the
device. `lindivert_open()` accepts the same filter language and options, then
negotiates the private ABI, configures the ring, installs the compiled program,
and starts the handle. Both return `EINVAL` for an invalid filter or flags;
`filter_error`, when non-null, receives the parser position and a
null-terminated message. Allocation failure returns `ENOMEM`. A null open
options pointer is invalid.

Open flags are `LINDIVERT_FLAG_SNIFF`, `LINDIVERT_FLAG_FORWARD_ONLY`, and
`LINDIVERT_FLAG_INCLUDE_FORWARD`; the latter two cannot be combined. Zero
`slots` and `slot_bytes` select defaults of 2048 slots and 4096 bytes per slot.
The options also carry priority, hold timeout, and maximum held-packet count.
`lindivert_get_hooks()` returns the public hook-mask bits selected by the
compiled filter; null arguments fail with `EINVAL`.

The shared filter lexer, parser, AST, and typed compiler are maintained in
`library/src/filter/`. The lagsw NFQUEUE and TC integrations build and reuse
that implementation rather than maintaining parser copies.

## Not yet specified

Next increments must define parameter controls and stable statistics semantics,
packet helpers, the complete filter grammar, and the precise public error
mapping.
