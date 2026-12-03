#include "internal.h"

#include <errno.h>
#include <stdlib.h>
#include <sys/ioctl.h>

int lindivert_verdict_batch(struct lindivert_handle* handle,
							struct lindivert_verdict_item* items,
							size_t count)
{
	struct lindivert_verdict* wire_items;
	struct lindivert_verdict_args args = {0};
	const uint32_t checksum_flags = LINDIVERT_CHECKSUM_CALC_IP | LINDIVERT_CHECKSUM_CALC_L4;

	if (handle == NULL || items == NULL || count == 0 || count > LINDIVERT_MAX_VERDICT_BATCH) {
		errno = EINVAL;
		return -1;
	}
	wire_items = calloc(count, sizeof(*wire_items));
	if (wire_items == NULL)
		return -1;
	for (size_t i = 0; i < count; ++i) {
		if (items[i].id == 0) {
			free(wire_items);
			errno = EINVAL;
			return -1;
		}
		wire_items[i].id = items[i].id;
		switch (items[i].action) {
		case LINDIVERT_ACTION_RESUME:
		case LINDIVERT_ACTION_DROP:
			if (items[i].data != NULL || items[i].length != 0 || items[i].flags != 0) {
				free(wire_items);
				errno = EINVAL;
				return -1;
			}
			wire_items[i].verdict =
				items[i].action == LINDIVERT_ACTION_RESUME ? LINDIVERT_V_RESUME : LINDIVERT_V_DROP;
			break;
		case LINDIVERT_ACTION_RESUME_MODIFIED:
			if (items[i].data == NULL || items[i].length == 0) {
				free(wire_items);
				errno = EINVAL;
				return -1;
			}
			if (items[i].length > LINDIVERT_MAX_PACKET) {
				free(wire_items);
				errno = EMSGSIZE;
				return -1;
			}
			if ((items[i].flags & ~checksum_flags) != 0) {
				free(wire_items);
				errno = EINVAL;
				return -1;
			}
			wire_items[i].verdict = LINDIVERT_V_RESUME_MOD;
			wire_items[i].data = (__u64)(uintptr_t)items[i].data;
			wire_items[i].len = items[i].length;
			if ((items[i].flags & LINDIVERT_CHECKSUM_CALC_IP) != 0)
				wire_items[i].flags |= LINDIVERT_CALC_IP;
			if ((items[i].flags & LINDIVERT_CHECKSUM_CALC_L4) != 0)
				wire_items[i].flags |= LINDIVERT_CALC_L4;
			break;
		default:
			free(wire_items);
			errno = EINVAL;
			return -1;
		}
	}

	args.items = (__u64)(uintptr_t)wire_items;
	args.count = (__u32)count;
	const int fd = lindivert_fd(handle);
	if (fd < 0 || ioctl(fd, LINDIVERT_IOC_VERDICT, &args) < 0) {
		const int saved_errno = errno;
		free(wire_items);
		errno = saved_errno;
		return -1;
	}
	for (size_t i = 0; i < count; ++i)
		items[i].status = (int32_t)wire_items[i].status;
	free(wire_items);
	return 0;
}

static int lindivert_single_verdict(struct lindivert_handle* handle,
									uint64_t id,
									enum lindivert_verdict_action action,
									const void* packet,
									uint32_t length,
									uint32_t flags)
{
	struct lindivert_verdict_item item = {
		.id = id,
		.action = action,
		.data = packet,
		.length = length,
		.flags = flags,
	};
	if (lindivert_verdict_batch(handle, &item, 1) < 0)
		return -1;
	if (item.status != 0) {
		errno = item.status;
		return -1;
	}
	return 0;
}

int lindivert_resume(struct lindivert_handle* handle, uint64_t id)
{
	return lindivert_single_verdict(handle, id, LINDIVERT_ACTION_RESUME, NULL, 0, 0);
}

int lindivert_resume_modified(struct lindivert_handle* handle,
							  uint64_t id,
							  const void* packet,
							  uint32_t length,
							  uint32_t flags)
{
	return lindivert_single_verdict(handle, id, LINDIVERT_ACTION_RESUME_MODIFIED, packet, length, flags);
}

int lindivert_drop(struct lindivert_handle* handle, uint64_t id)
{
	return lindivert_single_verdict(handle, id, LINDIVERT_ACTION_DROP, NULL, 0, 0);
}
