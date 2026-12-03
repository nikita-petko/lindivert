# Lindivert

Lindivert is a Linux packet-diversion module and user-space C library. It
captures matching IPv4 packets at Netfilter hooks and can either copy packets
while allowing them to continue, or hold them until an application resumes,
modifies, or drops them.

The public library is `liblindivert`; the kernel module is `lindivert.ko`, and
the module exposes `/dev/lindivert`. Applications should use the public C API
in `library/include/lindivert.h`, not the private ioctl or shared-ring ABI.

## What is documented here

- [Getting started](getting-started.md): prerequisites, building, loading, and
  linking the Xmake package.
- [Architecture](concepts/architecture.md): packet flow, hooks, handles, and
  fail-open behavior.
- [Filter language](concepts/filters.md): supported terms, operators, and
  layer selection.
- [API reference](api/index.md): public types and functions, with detailed
  handle and helper pages.
- [Examples](examples/sniff.md): capture packets and make held-packet
  decisions.
- [Kernel module](kernel/internals.md): module design, ABI boundary, tuning,
  and development.

The [full specification](specification.md) is the normative contract for
function behavior, error conditions, limits, and filter semantics. The API
pages here are a navigable guide to that contract.

## Important boundaries

- The diversion path, kernel filter VM, and injection API currently support
  IPv4. The packet parser and address helpers also support some IPv6
  operations; that does not enable IPv6 diversion.
- Lindivert is an independent Linux implementation inspired by the
  packet-diversion model of [WinDivert](https://github.com/basil00/Divert).
  Its API and private ABI are not compatible with WinDivert.
- The kernel module currently requires a 64-bit Linux kernel, matching
  prepared kernel headers, and `CAP_NET_ADMIN` in the network namespace where
  the handle is opened.
- Held packets fail open: timeout, send shutdown, stop, and close release
  outstanding packets according to the documented policy. Lindivert is not a
  persistent queue.

## Build this documentation

From the Lindivert directory:

```sh
python3 -m venv .venv-docs
. .venv-docs/bin/activate
python -m pip install -r requirements-docs.txt
python -m mkdocs serve
```

Build a static site with:

```sh
python -m mkdocs build --strict
```
