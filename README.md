# Lindivert

This repository contains the Linux kernel module and its module-only tests.
The lagsw user-space backend and backend tests live in the parent project.

Build the module with the kernel headers for the target kernel installed:

```sh
xmake build lindivert
```

Build and run the standalone VM test:

```sh
xmake build lindivert_vm_test
xmake run lindivert_vm_test
```
