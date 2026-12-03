# Lindivert driver and library spec

**Status:** draft, increment 0.3. This document records the current module
identity and the initial user-space library contract. The packet operations and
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

## POSIX conventions

Public functions return `0` or a nonnegative result on success, and `-1` on
failure with `errno` set. File descriptors are the handles and are intended to
work with normal POSIX descriptor operations. The library must not change
`errno` after a failed system call.

## Implemented API: ABI version query

```c
int lindivert_get_abi_version(int fd, uint32_t *version);
```

Queries the running module's ABI version through the supplied Lindivert file
descriptor. On success, returns `0` and writes the version to `*version`. On
failure, returns `-1`; a null `version` pointer fails with `EINVAL`, and errors
from the underlying device query are returned through `errno`. The output is
not modified on failure. The call does not open or close the descriptor.

This is a diagnostic primitive for the initial library increment. The eventual
`lindivert_open()` will perform ABI negotiation itself and report an
incompatible module with `EPROTONOSUPPORT`; ordinary consumers should not need
to query the ABI version directly.

## Implemented API: statistics

```c
int lindivert_get_stats(int fd, struct lindivert_stats *stats);
```

Copies the current per-handle counters into the public `lindivert_stats`
structure. Returns `0` on success and `-1` with `errno` on failure. A null
output pointer fails with `EINVAL`; on an ioctl error, the output is unchanged.
The public structure deliberately omits the private ABI's reserved fields.

## Not yet specified

The next increments must define and implement handle creation and filter
installation, receive and batch semantics, send/resume/drop behavior, shutdown
and descriptor lifecycle, parameter controls and stable statistics semantics,
packet helpers, filter grammar, and the precise public error mapping. Until
then, these operations remain private to the lagsw backend and the current
module ABI.
