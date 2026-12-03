# Getting started

## Requirements

- Linux and [Xmake](https://xmake.io/).
- A C/C++ toolchain to build the user-space library.
- A prepared kernel build tree matching the target kernel to build the module.
- A 64-bit kernel; the held-packet table uses 64-bit keys.

Building the library and unit tests does not require the kernel module or
kernel headers:

```sh
xmake build lindivert_user
xmake test
```

Build the user library and module for the running kernel:

```sh
xmake f -p linux -m release \
  --lindivert_kdir="/lib/modules/$(uname -r)/build" -y
xmake build lindivert_user lindivert
xmake test
```

`--lindivert_kdir` can point at another prepared kernel tree. The resulting
module must match the kernel where it will be loaded. Module builds are
available on Linux hosts; they are deliberately not part of the default
build because they require target kernel headers.

The module target creates `lindivert.ko`; building it does not install or load
it. For a local test system, an administrator can load a module built for the
running kernel:

```sh
sudo insmod lindivert.ko
ls -l /dev/lindivert
```

Use the system's normal module-management process for persistent installation.
Unload with `sudo rmmod lindivert` only after all handles have been closed.
Secure Boot or module-signing policies may require signing the module; see
[module signing](kernel/development.md#module-signing).

## Permissions and namespaces

The module creates `/dev/lindivert` with mode `0600`. Loading a module requires
root or `CAP_SYS_MODULE`. Opening a handle requires permission to open the
device and `CAP_NET_ADMIN` in the network namespace associated with the
opener. Device-node permissions alone do not grant the network capability.
Each handle attaches its hooks to the opener's network namespace.

## Link the library with Xmake

The repository includes an Xmake package recipe at
`packages/l/lindivert`. A consuming project can register the Lindivert
repository and link its public library:

```lua
add_repositories("lindivert /path/to/lindivert")
add_requires("lindivert")

target("packet-reader")
    set_kind("binary")
    add_files("main.c")
    add_packages("lindivert")
target_end()
```

Include `lindivert.h` from the package include path. The API is C and is
callable from C and C++. The package supplies the user-space library only; it
does not install, load, or manage `lindivert.ko`.

## First capture

The [sniff example](examples/sniff.md) opens a handle in non-blocking or
blocking mode, receives metadata and bytes, and handles interruption. In
sniff mode, packets continue through the network stack without waiting for a
verdict.

For applications that need to decide each matching packet, use hold mode and
submit a verdict for every received packet. See [hold and decide](examples/hold.md)
and the [handle reference](api/handles.md).
