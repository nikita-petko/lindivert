# Hold and decide

Without `LINDIVERT_FLAG_SNIFF`, matching packets are held until a verdict.
This example drops TCP packets to port 25 and resumes every other packet
matched by the filter. Because the filter itself only selects destination
port 25, the example drops each received match:

```c
#include <errno.h>
#include <stdio.h>
#include <stdint.h>

#include "lindivert.h"

int main(void)
{
    struct lindivert_open_options options = {0};
    struct lindivert_filter_error filter_error = {0};
    struct lindivert_handle *handle;
    uint8_t bytes[65536];
    int result = 0;

    options.flags = LINDIVERT_FLAG_RECV_BLOCK;
    handle = lindivert_open("tcp.DstPort == 25", &options, &filter_error);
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

        if (!(packet.flags & LINDIVERT_PACKET_F_HELD))
            continue;
        if (lindivert_drop(handle, packet.id) < 0) {
            perror("lindivert_drop");
            result = 1;
            break;
        }
    }

    lindivert_close(handle);
    return result;
}
```

The filter is deliberately narrow; do not use this sample as a general
firewall policy. A production holding application should submit a verdict for
every `LINDIVERT_PACKET_F_HELD` packet promptly. If it stops responding,
packets expire and resume by design. If verdict submission fails, handle the
error and decide whether to retry or terminate; closing the handle flushes
remaining held packets.

To pass a packet instead, call `lindivert_resume(handle, packet.id)`. For
modified bytes, call `lindivert_resume_modified()` with a complete IPv4
packet. See [handle and verdict semantics](../api/handles.md#verdicts).
