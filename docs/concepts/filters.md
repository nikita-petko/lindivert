# Filter language

Filters are case-sensitive expressions compiled in user space to a verified
program for the kernel VM. Whitespace is ignored. An empty filter matches
every IPv4 packet on the selected hooks.

## Grammar

```text
filter         = [ expression ] ;
expression     = disjunction ;
disjunction    = conjunction, { ("or" | "||"), conjunction } ;
conjunction    = unary, { ("and" | "&&"), unary } ;
unary          = ("not" | "!"), unary | "(", expression, ")" | atom ;
atom           = "true" | "false" | "ip" | "ipv6" | "tcp" | "udp"
               | "outbound" | "inbound"
               | tcp-flag, [ comparison, integer ]
               | address-field, comparison, ipv4-address
               | port-field, comparison, integer
               | "ifIdx", comparison, integer ;
comparison     = "==" | "!=" ;
tcp-flag       = "tcp.Fin" | "tcp.Syn" | "tcp.Rst"
               | "tcp.Psh" | "tcp.Ack" | "tcp.Urg" ;
address-field  = "ip.SrcAddr" | "ip.DstAddr" | "ip.Addr" ;
port-field     = "tcp.SrcPort" | "tcp.DstPort"
               | "udp.SrcPort" | "udp.DstPort" ;
```

`not`/`!` binds more tightly than `and`/`&&`, which binds more tightly than
`or`/`||`. Operators at the same level associate left to right. Integers use
C base-0 notation: decimal, leading-zero octal, or `0x` hexadecimal. Ports
are 0–65535; `ifIdx` is 0–4294967295; TCP-flag comparisons are 0 or 1.
Addresses use dotted-decimal IPv4 notation.

## Examples

```text
tcp
tcp and tcp.DstPort == 443
ip.SrcAddr == 192.0.2.10 or ip.DstAddr == 192.0.2.10
outbound and (udp.DstPort == 53 or tcp.DstPort == 443)
not (tcp.Rst or tcp.Fin)
ifIdx == 2 and ip
```

`ip.Addr == A` matches if either source or destination is `A`;
`ip.Addr != A` requires both to differ. Bare TCP flags test whether the bit is
set. Missing fields do not match, including under negation: a TCP port test
on UDP or on a later fragment is false.

`ipv6` is recognized for language compatibility but never matches in the
current IPv4 module. It does not enable IPv6 capture.

## Layer selection

Without layer flags, the compiler selects local input and local output.
`LINDIVERT_FLAG_FORWARD_ONLY` selects only the forward hook;
`LINDIVERT_FLAG_INCLUDE_FORWARD` adds forwarding to the default layers. These
two flags cannot be combined. `inbound` selects local input, `outbound`
selects local output and forwarding.

## Limits and validation

The compiler lowers boolean expressions into disjunctive rules and rejects
filters beyond the verifier's resource bounds: at most 512 clauses, 1024
hook rules, 4096 instructions, 64 sets, 65536 elements per set, and 1048576
set elements total.

Use `lindivert_validate_filter()` to parse and verify without opening the
device. Errors return `-1`, set `errno`, and optionally fill
`lindivert_filter_error` with a zero-based byte position and message.
`lindivert_open()` uses the same filter compiler and error reporting. The
[full specification](../specification.md) defines the precise grammar,
field behavior, and error mapping.
