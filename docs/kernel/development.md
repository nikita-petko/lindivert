# Kernel development and testing

## Build targets

Kernel module targets are available on a Linux host and use the kernel's own
kbuild. They are opt-in and require a configured kernel build tree:

```sh
xmake f -p linux --lindivert_kdir="/lib/modules/$(uname -r)/build" -y
xmake build -g lindivert
```

Use `--lindivert_kdir=/path/to/kernel/build` to target another prepared kernel.
The module must match the kernel that loads it. Xmake stages source and
generated kbuild files under the build directory; it does not place kbuild
outputs in the source tree.

Build the user library and tests separately:

```sh
xmake build lindivert_user
xmake test
```

The tests cover the user-space ABI/helpers, packet parsing, address helpers,
and filter VM behavior. Building or running unit tests does not require
loading the module. Integration tests that require a live module and
privileged packet traffic need a suitable Linux test host.

## Module signing

For kernels that reject unsigned modules, configure a signing key and
certificate when building:

```sh
xmake f --lindivert_sign_key=/path/to/signing_key.pem \
  --lindivert_sign_cert=/path/to/signing_cert.der \
  --lindivert_sign_hash=sha256
```

The certificate must be trusted by the target kernel, such as a distribution
key or a key enrolled through the platform's MOK process. Protect the private
key; do not commit it to the repository.

## Safe debugging checklist

1. Confirm the target kernel release and the kernel tree used for the build
   match. Check the module's vermagic with `modinfo`.
2. Confirm `/dev/lindivert` exists and the process has device access plus
   `CAP_NET_ADMIN` in the relevant network namespace.
3. Start with sniff mode and a narrow filter; inspect
   `lindivert_get_stats()` before testing hold mode.
4. In hold mode, ensure every packet marked `LINDIVERT_PACKET_F_HELD` reaches
   a verdict or is allowed to expire. Monitor `held_now`, `expired`,
   `flushed`, and `pass_limit`.
5. Keep `skb->mark` use in mind when configuring `release_marks`.

The GitHub Actions workflow builds the library and module and runs unit tests
on native x86_64 and arm64 Linux runners. It does not load the module or
exercise privileged live traffic.
