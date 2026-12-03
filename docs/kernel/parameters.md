# Module parameters and tuning

Kernel module parameters are global to the loaded module. Ring dimensions,
priority, hold timeout and maximum held count can also be chosen per handle
through `lindivert_open_options`. Prefer per-handle options where available.

## Module parameters

| Parameter | Default | Access | Effect |
|---|---:|---|---|
| `hold_ms` | `2000` ms | read/write | Default fail-open timeout for held packets whose handle did not specify one |
| `max_held` | `4096` | read/write | Default per-handle maximum held count where the handle did not specify one |
| `release_marks` | `0xff000000` | read-only | Pool of `skb->mark` bits used to avoid re-holding resumed packets at another hook |
| `wake_batch` | `32` | read/write | Wake a sleeping reader after this many unpublished-to-reader packets |
| `wake_us` | `50` µs | read/write | Maximum delay before waking a sleeping sniff reader after the first packet; `0` wakes per packet |
| `hold_wake_us` | `0` µs | read/write | Wake delay for holding handles; defaults to per-packet wakeup to limit verdict latency |

Runtime values are exposed by the kernel module through the standard module
parameter interface (for example, `/sys/module/lindivert/parameters/`).
Changing global defaults does not change a handle's already-selected ring
size, priority, or mode. A `hold_ms` update affects packets held after the
update; existing packets retain their original deadline.

## Release-mark pool

The default release-mark pool uses the top byte of `skb->mark`. If other
networking components use those bits, configure a non-conflicting pool before
opening handles. If no free bit is available, a holding handle can run
without the multi-hook release guard.

## Per-handle settings

`lindivert_open_options` selects:

- `slots`: power-of-two ring slot count; zero selects 2048.
- `slot_bytes`: bytes per slot including the private slot header; zero selects
  4096.
- `priority`: higher Lindivert priority runs earlier; valid range is
  -30000 through 30000.
- `hold_ms`: timeout in milliseconds; zero uses the module default. The
  maximum is 600000.
- `max_held`: maximum packets held at once; zero uses the module default. The
  maximum is 65536.

The private ABI constrains slots to 64–1048576, power-of-two; slot size to
128–65536 bytes, multiple of 16; and total ring allocation to at most 256 MiB.
The public API may reject or normalize invalid/default settings before
submitting them; use the documented public API contract rather than relying on
private ioctl details.

At runtime, `lindivert_setparam()` can change only the per-handle timeout and
maximum held count. It cannot resize a ring or switch sniff/hold mode.

## Tuning guidance

- Larger rings absorb bursts but use more memory per handle.
- Larger slots increase the maximum captured prefix per packet but reduce the
  number of slots under a fixed ring memory budget.
- Shorter wake delays reduce sleeping-reader latency but can increase wakeup
  overhead. `wake_batch` and `wake_us` apply to sniff traffic; holding
  handles use `hold_wake_us`.
- A low `max_held` bounds memory and packet latency under a slow consumer.
  When the limit is reached, new matches pass through unheld.
- A shorter `hold_ms` limits how long a stalled application can delay traffic.
  It is a fail-open horizon, not a retransmission or retry timeout.

See the detailed descriptions in `module/src/hook.c` and
`module/src/hold.c`, and the normative parameter behavior in the
[full specification](../specification.md).
