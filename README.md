# Lindivert

Lindivert is a Linux packet-diversion module and user-space C library. It lets
an application inspect matching IPv4 packets, optionally hold them for a
verdict, and resume, modify, or drop them. The public contract is documented
in [`SPEC.md`](SPEC.md); public C declarations are in
[`library/include/lindivert.h`](library/include/lindivert.h).

## What Lindivert does

The kernel module registers IPv4 Netfilter hooks for local input, forwarded,
and local output traffic. A verified filter program selects the packets each
handle observes:

```text
Linux network stack
        |
  IPv4 Netfilter hook
        |
   filter + priority chain
        +-- no match ------------------------------> continue in the stack
        +-- sniff match --> shared ring --> liblindivert --> application
        |                     original continues
        +-- hold match ----> shared ring --> liblindivert --> application
                              original waits         |
                                             resume / modify / drop
```

Applications use `liblindivert`, not the module's private ioctl structures or
ring layout. The library owns the device descriptor and mappings, exposes a
pollable descriptor, and provides optional blocking receive, batched verdicts,
packet metadata, and per-handle statistics.

The current feature set includes:

- Sniffing, or holding matching packets until a verdict, timeout, shutdown, or
  close.
- Filters combining IPv4 addresses, TCP/UDP protocol and ports, TCP flags,
  direction, interface index, and boolean operators.
- Resume, modified resume, drop, batch verdicts, and IPv4 packet injection.
- Hook selection for local input, forwarding, and local output; handles can be
  ordered by priority.
- Packet parsing, IPv4 checksum calculation, byte-order helpers, address
  formatting, and reusable filter compile/evaluate/format helpers.
- A shared-memory receive ring with `poll`/`epoll` support.

## Relationship to WinDivert

[WinDivert](https://github.com/basil00/Divert) provides packet interception on
Windows through a Windows Filtering Platform driver and user-mode library.
Lindivert brings a similar packet-diversion model to Linux using Netfilter, a
Linux kernel module, and a POSIX-style C API. It is an independent Linux
implementation, not a WinDivert port or drop-in replacement.

| Concept | WinDivert | Lindivert |
|---|---|---|
| Operating system | Windows | Linux |
| Kernel integration | WFP driver | `lindivert.ko`, using IPv4 Netfilter hooks |
| User-space interface | WinDivert DLL/API | `liblindivert`, public C API |
| Receive path | WinDivert receive calls | Ring-backed `lindivert_receive()` |
| Packet disposition | Send/reinject or drop | Resume, modified resume, inject, or drop |
| Filtering | WinDivert filter language | WinDivert-style subset, compiled to Lindivert's verified VM program |

The names and high-level operations are familiar, but the APIs, packet
metadata, hook behavior, installation model, and supported features differ.
Lindivert is not ABI-compatible with WinDivert. Its diversion path is IPv4
only; the standalone packet parser can also parse IPv6, but that does not make
the kernel module an IPv6 diverter. See [`SPEC.md`](SPEC.md) for the exact
contract and filter grammar.

The [lagsw project](https://github.com/nikita-petko/sw) uses Lindivert as its
default Linux packet backend. Its backend links the `liblindivert` package and
uses the public handle API; lagsw's module loader can embed and load a module
for a configured kernel.

## Build and test

Requirements:

- Linux and Xmake.
- A C/C++ toolchain for the user-space library.
- Kernel headers/build tree prepared for the target kernel to build the module.
  The module must be built for the kernel it will run on.

Build the library and tests without building/loading a kernel module:

```sh
xmake build lindivert_user
xmake test
```

Build the library and module for the running kernel:

```sh
xmake f -p linux -m release \
  --lindivert_kdir="/lib/modules/$(uname -r)/build" -y
xmake build lindivert_user lindivert
xmake test
```

To target another kernel, point `--lindivert_kdir` at its prepared build tree.
For cross builds, configure Xmake for the target architecture and use a
matching kernel tree. The CI workflow builds the library and module and runs
the tests on native x86_64 and arm64 Linux runners.

The module target produces `lindivert.ko`; building it does not install or load
it. An administrator can load a module built for the running kernel with
`insmod` or install it through the system's normal module-management process.
The library itself does not load or unload the module.

## Documentation

The MkDocs site source is in `docs/`, with configuration in `mkdocs.yml`.
Build or serve it locally with the instructions in the
[documentation home](docs/index.md). The
[GitHub Pages workflow](.github/workflows/docs.yml) deploys successful builds
from `master`; set the repository's Pages source to **GitHub Actions** before
the first deployment.

## Using the library

The Xmake package recipe is in `packages/l/lindivert`. A consuming Xmake
project can register this repository and link the package:

```lua
add_repositories("lindivert /path/to/lindivert")
add_requires("lindivert")

target("packet-reader")
    set_kind("binary")
    add_files("main.cc")
    add_packages("lindivert")
target_end()
```

The public API is C and can be called from C or C++. This small sniffing
example blocks for a matching TCP packet and prints its metadata:

```c
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

#include "lindivert.h"

int main(void)
{
	struct lindivert_open_options options = {0};
	struct lindivert_filter_error filter_error = {0};
	struct lindivert_handle* handle;
	uint8_t bytes[65536];
	int result = 0;

	options.flags = LINDIVERT_FLAG_SNIFF | LINDIVERT_FLAG_RECV_BLOCK;
	handle = lindivert_open("tcp", &options, &filter_error);
	if (handle == NULL) {
		if (filter_error.message[0] != '\0')
			fprintf(stderr, "filter error at byte %u: %s\n",
					filter_error.position, filter_error.message);
		else
			perror("lindivert_open");
		return 1;
	}

	for (;;) {
		struct lindivert_packet packet = {0};
		size_t length = 0;
		int rc = lindivert_receive(handle, bytes, sizeof(bytes), &length, &packet);

		if (rc < 0 && errno == EINTR)
			continue;
		if (rc < 0) {
			perror("lindivert_receive");
			result = 1;
			break;
		}
		if (length == 0)
			break;

		printf("packet=%" PRIu64 " captured=%zu total=%" PRIu32 " hook=%u\n",
			   packet.id, length, packet.length, (unsigned)packet.hook);
	}

	lindivert_close(handle);
	return result;
}
```

This example uses sniff mode, so matching packets continue through the stack
without requiring a verdict. Without `LINDIVERT_FLAG_SNIFF`, a matching packet
is held until resumed, modified, dropped, or released by the configured
fail-open policy. `LINDIVERT_FLAG_RECV_BLOCK` only changes what happens when
the ring is empty; nonblocking receive is the default.

## Runtime requirements and limitations

- The module must already be loaded and `/dev/lindivert` accessible before
  `lindivert_open()` succeeds. The parent lagsw integration has a separate
  module-loading path; the standalone library does not.
- Loading a module requires root or `CAP_SYS_MODULE`. Opening a handle requires
  `CAP_NET_ADMIN` in the relevant network namespace, as well as permission to
  open the device node. Granting device-node access alone does not grant
  `CAP_NET_ADMIN`.
- Handles attach to local input/output and/or forwarding hooks. The default
  filter layers are local input and output; use the open flags to select
  forward-only or include forwarding.
- The diversion path, filter VM, and injection API currently handle IPv4.
  Parsing and formatting helpers have some IPv6 support, but do not add IPv6
  diversion support.
- When a packet exceeds the configured capture size, the module may publish a
  truncated capture; an undersized receive buffer consumes the ring slot and
  returns `EMSGSIZE`. A full ring follows the current pass-through policy.
- Held packets are fail-open: timeout, send shutdown, stop, and close release
  them according to the documented policy. This is not a persistent packet
  queue.

For return values, filter syntax and error positions, parameters, counters,
limits, and precise hook semantics, use the complete [`SPEC.md`](SPEC.md).

## License

Lindivert is licensed under the GNU General Public License, version 2 only.
See [`LICENSE`](LICENSE) for the full terms.
