# Lindivert driver and library spec

**Status:** complete, increment 1.5. This document defines the module identity
and current user-space library contract.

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
int lindivert_getparam(const struct lindivert_handle *handle,
                       enum lindivert_param param, uint64_t *value);
int lindivert_setparam(struct lindivert_handle *handle,
                       enum lindivert_param param, uint64_t value);
int lindivert_resume(struct lindivert_handle *handle, uint64_t id);
int lindivert_resume_modified(struct lindivert_handle *handle, uint64_t id,
                              const void *packet, uint32_t length,
                              uint32_t flags);
int lindivert_inject(struct lindivert_handle *handle, const void *packet,
                     uint32_t length, uint32_t ifindex, uint32_t flags);
int lindivert_drop(struct lindivert_handle *handle, uint64_t id);
void lindivert_close(struct lindivert_handle *handle);
int lindivert_get_stats(const struct lindivert_handle *handle,
                        struct lindivert_stats *stats);
```

`lindivert_fd()` returns the borrowed pollable descriptor, or `-1` with
`EINVAL` for a null handle. `lindivert_receive()` copies one ring packet and
its metadata, then consumes the ring slot. With the default options, an empty
ring returns `-1` with `EAGAIN`. `LINDIVERT_FLAG_RECV_BLOCK` makes receive wait
for ring data instead; the wait is interruptible, so a signal returns `-1`
with `EINTR`. `lindivert_shutdown(..., LINDIVERT_SHUTDOWN_RECV)` wakes blocked
receivers; they drain packets already in the ring, then return `0` with
`*length == 0`. The borrowed descriptor remains pollable regardless of this
flag. If the captured packet exceeds `capacity`, the slot is still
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

`lindivert_inject()` submits an IPv4 packet as if it arrived on `ifindex` in
the handle's network namespace. The interface must exist and be up; a missing
interface returns `ENODEV`, and a down interface returns `ENETDOWN`. The module
validates the IPv4 header and uses the IP total length, ignoring trailing bytes
in the supplied buffer. Null arguments, a zero length, or unknown checksum
flags fail with `EINVAL`; a buffer larger than `LINDIVERT_MAX_PACKET` fails
with `EMSGSIZE`. `flags` accepts `LINDIVERT_CHECKSUM_CALC_IP` and
`LINDIVERT_CHECKSUM_CALC_L4`: the first recomputes the IPv4 header checksum;
the second recomputes an unfragmented TCP/UDP checksum and clears offload
state. The caller's packet buffer is not modified. The module reports malformed
or truncated IPv4 packets with `EINVAL`; the library preserves device errors,
including `EFAULT`, `ENOMEM`, and `ESHUTDOWN`.

The injected packet enters the receive path and traverses PREROUTING, routing,
and FORWARD when applicable. On the synchronous path, the injecting handle
and handles at equal or higher priority skip it; lower-priority handles may
capture it. This loop-avoidance marker is per-CPU, so receive packet steering
to another CPU can make the injected packet visible to the injecting handle.

`lindivert_close()` stops the handle, lets the module release held packets,
unmaps the ring, and closes the owned descriptor. It is a no-op for a null
handle. `lindivert_get_stats()` copies the current per-handle counters into
the public `lindivert_stats` structure; a null handle or output pointer fails
with `EINVAL`, and the output is unchanged on failure. Counters are cumulative
from open and are not reset by reads. `held_now` is a current gauge; all other
fields are cumulative counters. The kernel sums per-CPU counters without
stopping packet processing, so a snapshot is approximate rather than an
instantaneously consistent view. The public structure deliberately omits the
private ABI's reserved fields.

The counters mean:

- `seen` and `matched` count packets reaching the hook and passing the filter.
- `copied`, `truncated`, and `dropped_full` count ring publication, short
  captures, and matches passed through because the ring was full.
- `held`, `resumed`, `verdict_dropped`, `expired`, and `flushed` count packets
  held, resumed by a verdict, dropped by a verdict, resumed after timeout, and
  resumed on SEND shutdown, stop, or close.
- `dev_dropped` and `resume_lost` count held packets dropped because a network
  device disappeared or the packet could not continue through the hook chain.
- `pass_unsupported` and `pass_limit` count matches passed without holding
  because the packet could not be held or a resource/hold limit was reached.
- `modified`, `mod_dropped`, and `ct_detached` count successful modified
  resumes, modifications dropped on failure, and modified packets whose
  connection-tracking entry was detached.
- `injected` and `inject_failed` count packet injection attempts and failures.
- `wakeups` counts reader wake-up calls; it is not a packet count.

Counters may advance concurrently with a query. `held_now` may rise or fall
between calls and includes only packets currently in the handle's held table.

## Implemented API: parameters

```c
int lindivert_getparam(const struct lindivert_handle *handle,
                       enum lindivert_param param, uint64_t *value);
int lindivert_setparam(struct lindivert_handle *handle,
                       enum lindivert_param param, uint64_t value);
```

`getparam` reports `QUEUE_LENGTH` in ring slots and `QUEUE_SIZE` as the total
payload capacity in bytes (`slots * (slot_bytes - slot_header_bytes)`).
`QUEUE_TIME` is the current per-handle hold timeout in milliseconds;
`MAX_HELD` is the maximum simultaneously held-packet count. `HOLD_MODE` is
`LINDIVERT_HOLD_MODE_SNIFF` or `LINDIVERT_HOLD_MODE_HOLD`; `OVERFLOW` and
`ONCLOSE` currently report `LINDIVERT_OVERFLOW_PASS` and
`LINDIVERT_ONCLOSE_PASS`; `VERSION` is the module ABI version.
The output value is unchanged on failure.

`setparam` currently supports `QUEUE_TIME` (1 through 600000 ms) and
`MAX_HELD` (1 through 65536). A timeout update affects packets held after the
call; each existing held packet retains its original deadline. Lowering
`MAX_HELD` does not release packets already held. New matches pass without
holding until the current held count is below the new limit. The limit check is
serialized with packet insertion.

Ring dimensions, hold mode, overflow policy, close policy, and version are
read-only after open; attempting to set them fails with `EOPNOTSUPP`. Unknown
parameters or invalid values fail with `EINVAL`. Null handles or output
pointers fail with `EINVAL`.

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

Open flags are `LINDIVERT_FLAG_SNIFF`, `LINDIVERT_FLAG_FORWARD_ONLY`,
`LINDIVERT_FLAG_INCLUDE_FORWARD`, and `LINDIVERT_FLAG_RECV_BLOCK`;
`FORWARD_ONLY` and `INCLUDE_FORWARD` cannot be combined. `RECV_BLOCK` only
changes the empty-ring behavior of `lindivert_receive()`. Zero `slots` and
`slot_bytes` select defaults of 2048 slots and 4096 bytes per slot. The options
also carry priority, hold timeout, and maximum held-packet count.
`lindivert_get_hooks()` returns the public hook-mask bits selected by the
compiled filter; null arguments fail with `EINVAL`.

The shared filter lexer, parser, AST, and typed compiler are maintained in
`library/src/filter/`. The lagsw NFQUEUE and TC integrations build and reuse
that implementation rather than maintaining parser copies. The accepted
filter language and error mapping are defined below.

## Implemented API: compiled filters

```c
int lindivert_compile_filter(const char *filter, uint32_t flags,
                             lindivert_compiled_filter **compiled_filter,
                             struct lindivert_filter_error *filter_error);
int lindivert_eval_filter(const lindivert_compiled_filter *compiled_filter,
                          const void *packet,
                          const struct lindivert_packet *metadata,
                          int *matches);
int lindivert_format_filter(const lindivert_compiled_filter *compiled_filter,
                            char *buffer, size_t capacity, size_t *length);
void lindivert_free_filter(lindivert_compiled_filter *compiled_filter);
```

`lindivert_compile_filter()` compiles and verifies the same filter language as
`lindivert_validate_filter()` and `lindivert_open()`, without opening the
device. It accepts the same flags and reports filter errors in the same way.
The output pointer is required and is set to null before compilation; success
returns an opaque object that owns its program and can be evaluated or
formatted repeatedly.

`lindivert_eval_filter()` evaluates the compiled program against a captured
IPv4 packet and its `lindivert_packet` metadata. It uses `captured_length` as
the available bytes, `length` as the original packet length, the interface
indices, and the hook. A valid hook not selected by the compiled filter
returns success with `*matches` set to zero. IPv6 packets return success as a
non-match; unsupported IP versions fail with `EAFNOSUPPORT`. Null arguments,
invalid hook values, zero captured length, or a captured length greater than
the original length fail with `EINVAL`; a truncated or malformed IPv4 header
fails with `EMSGSIZE` or `EINVAL`. Packet fields not present in the available
prefix, including transport fields for an absent or truncated transport
header, do not match, even when negated. On success, `*matches` is set to 0
or 1; it is unchanged on failure.

`lindivert_format_filter()` writes a canonical expression equivalent to the
compiled filter. `length` excludes the terminating NUL. Passing a null buffer
with zero capacity queries the required length; otherwise capacity must be
greater than `length` to include the terminator. Insufficient capacity fails
with `ENOSPC`, does not modify the buffer, and still reports the required
length. Null or inconsistent arguments fail with `EINVAL`. The compiled object
must remain alive while any helper is using it. `lindivert_free_filter()`
releases it and accepts a null pointer.

## Implemented API: IPv4 checksum calculation

```c
int lindivert_calc_checksums(uint8_t *packet, uint32_t length);
```

Recalculates the IPv4 header checksum and, for an unfragmented IPv4 TCP or UDP
packet, its transport checksum. IPv4 options are included in the header
checksum. UDP checksums use the UDP length field; a resulting zero checksum is
transmitted as `0xffff`. For fragmented packets or other IP protocols, only
the IPv4 header checksum is recalculated because a complete transport checksum
cannot be derived from an individual fragment or an unsupported protocol.

The function returns `0` on success. A null packet or malformed IPv4/TCP/UDP
header fails with `EINVAL`; a truncated packet, inconsistent total length, or
packet larger than the IPv4 maximum fails with `EMSGSIZE`; non-IPv4 packets fail
with `EAFNOSUPPORT`. Failure leaves the packet unchanged. An IPv4 total length
of zero is treated as the supplied buffer length.

## Implemented API: packet parsing

```c
int lindivert_parse_packet(const uint8_t *packet, uint32_t length,
                           struct lindivert_parsed_packet *parsed);
```

Parses a raw IPv4 or IPv6 packet without modifying it. On success, the output
reports the effective packet length, IP version, base-header length, final
protocol, and the transport-header offset and available length. Offsets are
from the start of the supplied buffer. IPv4 options are included in
`ip_header_length`; for IPv6 it is 40 bytes, while `transport_offset` includes
any recognized extension headers. A zero IPv4 total length or IPv6 payload
length with trailing bytes uses the supplied buffer length.

The function returns `0` for a valid IP header, even when a transport header is
absent or unsupported; `LINDIVERT_PARSE_F_HAS_TRANSPORT` is set only when a
complete TCP or UDP header is present. `LINDIVERT_PARSE_F_FRAGMENTED` marks
fragmented packets; a first fragment may still report its transport header.
When no supported transport header is present, `transport_offset` and
`transport_length` are zero.
Null arguments fail with `EINVAL`, truncated IP headers or packets fail with
`EMSGSIZE`, malformed IP lengths fail with `EINVAL`, and unsupported IP
versions fail with `EAFNOSUPPORT`. On failure, `parsed` is unchanged.

## Implemented API: byte order and address formatting

```c
uint16_t lindivert_ntohs(uint16_t value);
uint32_t lindivert_ntohl(uint32_t value);
uint16_t lindivert_htons(uint16_t value);
uint32_t lindivert_htonl(uint32_t value);
int lindivert_format_ipv4_address(const uint8_t address[4], char *buffer,
                                  size_t capacity);
int lindivert_format_ipv6_address(const uint8_t address[16], char *buffer,
                                  size_t capacity);
```

The byte-order functions convert between host and network order and are
identity operations on big-endian hosts. Address formatters accept address
bytes in network order. IPv4 is returned in dotted-decimal notation; IPv6 is
returned as eight lowercase, zero-padded hexadecimal groups, matching the
library's packet-reporting format. Both formatters return `0` on success;
null pointers fail with `EINVAL`, insufficient capacity (including space for
the terminator) fails with `ENOSPC`, and the output buffer is unchanged on
failure.

## Filter grammar and error mapping

The filter is case-sensitive. Whitespace is ignored, and an empty or
whitespace-only filter matches every IPv4 packet on the selected hooks. The
grammar is:

```text
filter       = [ expression ] ;
expression   = disjunction ;
disjunction  = conjunction, { ( "or" | "||" ), conjunction } ;
conjunction  = unary, { ( "and" | "&&" ), unary } ;
unary        = ( "not" | "!" ), unary
             | "(", expression, ")"
             | atom ;
atom         = "true" | "false" | "ip" | "ipv6" | "tcp" | "udp"
             | "outbound" | "inbound"
             | tcp-flag, [ comparison, integer ]
             | address-field, comparison, ipv4-address
             | port-field, comparison, integer
             | "ifIdx", comparison, integer ;
comparison   = "==" | "!=" ;
tcp-flag     = "tcp.Fin" | "tcp.Syn" | "tcp.Rst"
             | "tcp.Psh" | "tcp.Ack" | "tcp.Urg" ;
address-field = "ip.SrcAddr" | "ip.DstAddr" | "ip.Addr" ;
port-field   = "tcp.SrcPort" | "tcp.DstPort"
             | "udp.SrcPort" | "udp.DstPort" ;
ipv4-address = dotted-decimal IPv4 address ;
integer      = decimal | octal | hexadecimal ;
```

Unary `not`/`!` binds more tightly than `and`/`&&`, which binds more tightly
than `or`/`||`; operators at the same level associate left to right.
`integer` uses C base-0 notation: decimal, a leading-zero octal value, or a
`0x` hexadecimal value. Ports are limited to 0–65535 and `ifIdx` to
0–4294967295. TCP-flag comparison values are limited to 0 or 1. IPv4 addresses
are parsed as dotted-decimal addresses.

`ip` matches the module's IPv4 traffic; `ipv6` is recognized but cannot match
in this IPv4-only module. `tcp` and `udp` test the IP protocol. A bare TCP flag
tests whether that bit is set; `== 0` and `!= 1` test that it is clear, while
`== 1` and `!= 0` test that it is set. `ip.Addr == A` matches when either
address is `A`; `ip.Addr != A` requires both addresses to differ from `A`.
TCP flags and transport ports require the corresponding transport header;
tests of an absent field fail even when negated.

`outbound` selects local-output traffic and `inbound` selects local-input
traffic. Forwarded packets are treated as outbound. `ifIdx` matches the input
interface on local-input traffic and output interface on local-output traffic;
on forwarded traffic, equality matches either interface and inequality
requires both interfaces to differ. Without layer flags, the compiler selects
local input and output hooks. `LINDIVERT_FLAG_FORWARD_ONLY` selects only the
forward hook; `LINDIVERT_FLAG_INCLUDE_FORWARD` adds it to matching
non-inbound traffic. Those flags cannot be combined. `LINDIVERT_FLAG_SNIFF`
changes hold behavior, not filter selection.

The compiler lowers boolean expressions to disjunctive rules. It rejects
filters that expand beyond 512 clauses or 1024 hook rules, exceed 4096
instructions, use more than 64 sets, exceed 65536 elements in one set, or
exceed 1048576 set elements in total.

For `lindivert_validate_filter()` and filter validation in
`lindivert_open()`, null filters, invalid flags, unsupported terms/operators,
invalid literals, and complexity/verifier failures return `-1` with `errno`
set to `EINVAL`. Allocation failure returns `ENOMEM`. A non-null
`filter_error` is cleared on entry and success; on filter errors it receives a
null-terminated message and a zero-based byte offset into the input. The
position identifies the offending token for lexical, syntax and literal
errors; errors not tied to an input token (including complexity limits) use
position zero. The message is truncated, if necessary, to fit its
256-byte buffer. `lindivert_open()` also sets a message for null options.
After successful local validation, device, ABI and system-call failures are
returned through `errno` and leave `filter_error` clear.
