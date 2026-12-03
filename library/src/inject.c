#include "internal.h"

#include <errno.h>
#include <sys/ioctl.h>

int lindivert_inject(struct lindivert_handle* handle,
					 const void* packet,
					 uint32_t length,
					 uint32_t ifindex,
					 uint32_t flags)
{
	const uint32_t checksum_flags = LINDIVERT_CHECKSUM_CALC_IP | LINDIVERT_CHECKSUM_CALC_L4;
	struct lindivert_inject_args args = {0};

	if (handle == NULL || packet == NULL || length == 0) {
		errno = EINVAL;
		return -1;
	}
	if (length > LINDIVERT_MAX_PACKET) {
		errno = EMSGSIZE;
		return -1;
	}
	if ((flags & ~checksum_flags) != 0) {
		errno = EINVAL;
		return -1;
	}

	args.data = (__u64)(uintptr_t)packet;
	args.len = length;
	if ((flags & LINDIVERT_CHECKSUM_CALC_IP) != 0)
		args.flags |= LINDIVERT_CALC_IP;
	if ((flags & LINDIVERT_CHECKSUM_CALC_L4) != 0)
		args.flags |= LINDIVERT_CALC_L4;
	args.ifindex = ifindex;

	const int fd = lindivert_fd(handle);
	if (fd < 0)
		return -1;
	return ioctl(fd, LINDIVERT_IOC_INJECT, &args);
}
