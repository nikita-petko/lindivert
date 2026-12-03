# Lindivert

This repository contains the Linux kernel module and its module-only tests.
The lagsw user-space backend and backend tests live in the parent project.

Build the module with the kernel headers for the target kernel installed:

```sh
xmake build swdivert
```

Build and run the standalone VM test:

```sh
xmake build lindivert_vm_test
xmake run lindivert_vm_test
```

`swdivert_echo` and `lindivert_echo_test` provide an optional end-to-end module
integration check; `scripts/tests/test_lindivert_echo.sh` loads the test module and
therefore requires root.
