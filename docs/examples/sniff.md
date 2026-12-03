# Sniff packets

This C example observes TCP packets on the default local input/output hooks.
Sniff mode copies matches to the ring and lets the original packets continue
without requiring a verdict.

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
    struct lindivert_handle *handle;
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

        printf("id=%" PRIu64 " captured=%zu total=%" PRIu32
               " hook=%u\n", packet.id, length, packet.length,
               (unsigned)packet.hook);
    }

    lindivert_close(handle);
    return result;
}
```

Include the package's public header and link `liblindivert`. See
[getting started](../getting-started.md#link-the-library-with-xmake) for the
Xmake dependency. The handle requires the module to be loaded and the opener
to have device access and `CAP_NET_ADMIN`.

This example intentionally uses blocking receive. Use non-blocking receive
and poll `lindivert_fd(handle)` when integrating with an event loop. To stop a
blocked reader cleanly from another thread, call
`lindivert_shutdown(handle, LINDIVERT_SHUTDOWN_RECV)`; after queued packets
are drained, receive returns zero.
