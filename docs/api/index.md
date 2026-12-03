# Public API

Include `lindivert.h` and link `liblindivert`. The public API is C, with C++
linkage guards. The handle is opaque; it owns the device descriptor and ring
mappings created by `lindivert_open()`.

## Conventions

- Status-returning functions return `0` on success and `-1` on failure with
  `errno` set. `lindivert_open()` returns a handle or `NULL`; inspect
  `errno`, and optionally the filter error output.
- `lindivert_fd()` returns a borrowed descriptor for `poll`/`epoll`. Do not
  close it directly; `lindivert_close()` owns that lifecycle.
- Packet byte pointers passed into the API are borrowed only for the duration
  of the call unless the function's contract says otherwise.
- Functions that expose helpers (packet parse, checksums, address formatting,
  filter compilation) can be used without opening a device.
- The library negotiates private ABI version 1 during open. Applications
  should not include private module headers.

## Types and flags

Core public structures:

| Type | Purpose |
|---|---|
| `lindivert_open_options` | Hook selection, priority, ring dimensions, hold timeout and hold limit |
| `lindivert_packet` | Packet ID, timestamp, full/captured lengths, interfaces, hook and flags |
| `lindivert_verdict_item` | One resume, modified-resume, or drop action for batch submission |
| `lindivert_stats` | Per-handle cumulative counters plus current held-packet gauge |
| `lindivert_filter_error` | Filter error byte offset and diagnostic message |
| `lindivert_parsed_packet` | Parsed IP and transport offsets, lengths, version, protocol and flags |

Open flags: `LINDIVERT_FLAG_SNIFF` enables copy-and-pass behavior;
`LINDIVERT_FLAG_FORWARD_ONLY` selects only forwarding;
`LINDIVERT_FLAG_INCLUDE_FORWARD` adds forwarding to the default local hooks;
`LINDIVERT_FLAG_RECV_BLOCK` makes receive wait when the ring is empty.

Verdict actions are `LINDIVERT_ACTION_RESUME`,
`LINDIVERT_ACTION_RESUME_MODIFIED`, and `LINDIVERT_ACTION_DROP`. Checksum
flags are `LINDIVERT_CHECKSUM_CALC_IP` and
`LINDIVERT_CHECKSUM_CALC_L4`. `LINDIVERT_PACKET_F_TRUNCATED` signals a short
capture; `LINDIVERT_PACKET_F_HELD` signals that the packet needs a verdict
unless the handle has been shut down.

## Function groups

| Area | Functions |
|---|---|
| Handle lifecycle | `lindivert_open`, `lindivert_close`, `lindivert_fd`, `lindivert_get_hooks`, `lindivert_shutdown` |
| Receive and verdict | `lindivert_receive`, `lindivert_verdict_batch`, `lindivert_resume`, `lindivert_resume_modified`, `lindivert_drop` |
| Configuration and metrics | `lindivert_getparam`, `lindivert_setparam`, `lindivert_get_stats`, `lindivert_get_abi_version` |
| Packet utility | `lindivert_parse_packet`, `lindivert_calc_checksums`, byte-order and IP-address formatting functions |
| Filter utility | `lindivert_validate_filter`, `lindivert_compile_filter`, `lindivert_eval_filter`, `lindivert_format_filter`, `lindivert_free_filter` |
| Injection | `lindivert_inject` |

## Function signatures

The public declarations are in `library/include/lindivert.h`.

```c
/* ABI and handle lifecycle */
int lindivert_get_abi_version(int fd, uint32_t *version);
struct lindivert_handle *lindivert_open(
    const char *filter, const struct lindivert_open_options *options,
    struct lindivert_filter_error *filter_error);
void lindivert_close(struct lindivert_handle *handle);
int lindivert_fd(const struct lindivert_handle *handle);
int lindivert_get_hooks(const struct lindivert_handle *handle, uint32_t *hooks);
int lindivert_shutdown(struct lindivert_handle *handle, uint32_t how);

/* Receive, verdicts, parameters, and statistics */
int lindivert_receive(struct lindivert_handle *handle, void *buffer,
                      size_t capacity, size_t *length,
                      struct lindivert_packet *packet);
int lindivert_verdict_batch(struct lindivert_handle *handle,
                            struct lindivert_verdict_item *items, size_t count);
int lindivert_resume(struct lindivert_handle *handle, uint64_t id);
int lindivert_resume_modified(struct lindivert_handle *handle, uint64_t id,
                              const void *packet, uint32_t length,
                              uint32_t flags);
int lindivert_drop(struct lindivert_handle *handle, uint64_t id);
int lindivert_getparam(const struct lindivert_handle *handle,
                       enum lindivert_param param, uint64_t *value);
int lindivert_setparam(struct lindivert_handle *handle,
                       enum lindivert_param param, uint64_t value);
int lindivert_get_stats(const struct lindivert_handle *handle,
                        struct lindivert_stats *stats);
int lindivert_inject(struct lindivert_handle *handle, const void *packet,
                     uint32_t length, uint32_t ifindex, uint32_t flags);

/* Filter and packet helpers */
int lindivert_validate_filter(const char *filter, uint32_t flags,
                              struct lindivert_filter_error *filter_error);
int lindivert_compile_filter(const char *filter, uint32_t flags,
                             lindivert_compiled_filter **compiled_filter,
                             struct lindivert_filter_error *filter_error);
int lindivert_eval_filter(const lindivert_compiled_filter *compiled_filter,
                          const void *packet,
                          const struct lindivert_packet *metadata,
                          int *matches);
int lindivert_format_filter(const lindivert_compiled_filter *compiled_filter,
                            char *buffer, size_t capacity, size_t *length);
void lindivert_free_filter(lindivert_compiled_filter *compiled_filter);
int lindivert_parse_packet(const uint8_t *packet, uint32_t length,
                           struct lindivert_parsed_packet *parsed);
int lindivert_calc_checksums(uint8_t *packet, uint32_t length);
uint16_t lindivert_ntohs(uint16_t value);
uint32_t lindivert_ntohl(uint32_t value);
uint16_t lindivert_htons(uint16_t value);
uint32_t lindivert_htonl(uint32_t value);
int lindivert_format_ipv4_address(const uint8_t address[4], char *buffer,
                                  size_t capacity);
int lindivert_format_ipv6_address(const uint8_t address[16], char *buffer,
                                  size_t capacity);
```

See [handles and packet I/O](handles.md) for lifecycle and verdict semantics,
[helper APIs](helpers.md) for packet/filter utilities, and the
[filter language](../concepts/filters.md) for supported syntax.

The complete function signatures and normative error behavior live in the
[full specification](../specification.md), particularly its handle
operations, compiled-filter, and packet-helper sections.
