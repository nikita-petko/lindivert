# Helper APIs

These utilities do not require a live handle unless explicitly noted.

## Filter helpers

`lindivert_validate_filter()` validates an expression without opening the
device. `lindivert_compile_filter()` creates an opaque compiled object that
can be evaluated and formatted:

```c
struct lindivert_filter_error error = {0};
lindivert_compiled_filter *compiled = NULL;

if (lindivert_compile_filter("tcp.DstPort == 443", 0, &compiled, &error) == 0) {
    /* evaluate or format compiled */
    lindivert_free_filter(compiled);
}
```

`lindivert_eval_filter()` evaluates against captured IPv4 bytes plus packet
metadata. It uses `captured_length`, hook, interface indices, and original
length. A truncated/malformed header can fail; absent fields do not match,
even under negation. IPv6 input is a non-match. `lindivert_format_filter()`
returns a canonical equivalent expression; passing a null buffer and zero
capacity queries the required output length.

See the [filter language](../concepts/filters.md) for syntax and the
[full specification](../specification.md) for exact behavior and errors.

## Packet parsing and checksums

`lindivert_parse_packet()` parses raw IPv4 or IPv6 without modifying it. It
reports effective packet length, IP version, base-header length, final
protocol, transport offset and available transport length. The
`LINDIVERT_PARSE_F_HAS_TRANSPORT` flag is set only for a complete supported
TCP/UDP header. `LINDIVERT_PARSE_F_FRAGMENTED` marks fragments.

`lindivert_calc_checksums()` recalculates the IPv4 header checksum and, for
unfragmented TCP/UDP packets, the transport checksum. For fragments and other
protocols it recalculates only the IP checksum. Failure leaves the input
unchanged.

## Byte order and address formatting

`lindivert_ntohs()`, `lindivert_ntohl()`, `lindivert_htons()`, and
`lindivert_htonl()` convert 16- or 32-bit values between host and network
byte order.

`lindivert_format_ipv4_address()` writes dotted-decimal IPv4. The IPv6 helper
formats eight lowercase, zero-padded hexadecimal groups. Address bytes are in
network order; `capacity` includes the terminating NUL.

## Injection

`lindivert_inject()` injects a complete IPv4 packet as received on the
specified interface index in the handle's network namespace. The interface
must exist and be up. The supplied buffer is not modified; the IP total length
determines the bytes used, so trailing buffer bytes are ignored. Checksum
flags can request IPv4 header and unfragmented TCP/UDP checksum calculation.

Injected traffic traverses PREROUTING and routing and can reach FORWARD. On
the synchronous path, the injecting handle and same-or-higher-priority
handles skip the packet; CPU receive steering can defeat this loop avoidance.
Injection fails with `ESHUTDOWN` after send shutdown.
