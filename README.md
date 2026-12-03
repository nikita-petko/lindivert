# Lindivert

This repository contains the Linux kernel module and its module-only tests.
The lagsw user-space backend and backend tests live in the parent project.

The draft driver contract is in [`SPEC.md`](SPEC.md). The public C API starts in
`library/include/lindivert.h`; its first implemented operation queries the ABI
version without exposing a raw ioctl.

Build the user-space library with `xmake build lindivert_user`.

Build the module with the kernel headers for the target kernel installed:

```sh
xmake build lindivert
```

Build and run the standalone VM test:

```sh
xmake build lindivert_vm_test
xmake run lindivert_vm_test
```
