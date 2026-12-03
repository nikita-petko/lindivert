#include "internal.h"

#include <errno.h>
#include <sys/ioctl.h>

#include "../../module/include/lindivert_abi.h"

int lindivert_get_abi_version(int fd, uint32_t* version)
{
	if (version == 0) {
		errno = EINVAL;
		return -1;
	}

	__u32 value;
	if (ioctl(fd, LINDIVERT_IOC_VERSION, &value) < 0)
		return -1;

	*version = value;
	return 0;
}

int lindivert_getparam(const struct lindivert_handle* handle, enum lindivert_param param, uint64_t* value)
{
	struct lindivert_param_args args = {.param = param};

	if (handle == NULL || value == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (ioctl(lindivert_fd(handle), LINDIVERT_IOC_GET_PARAM, &args) < 0)
		return -1;
	*value = args.value;
	return 0;
}

int lindivert_setparam(struct lindivert_handle* handle, enum lindivert_param param, uint64_t value)
{
	struct lindivert_param_args args = {
		.param = param,
		.value = value,
	};

	if (handle == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (ioctl(lindivert_fd(handle), LINDIVERT_IOC_SET_PARAM, &args) < 0)
		return -1;
	return 0;
}

int lindivert_get_stats(const struct lindivert_handle* handle, struct lindivert_stats* stats)
{
	if (handle == NULL || stats == NULL) {
		errno = EINVAL;
		return -1;
	}

	struct lindivert_abi_stats value;
	if (ioctl(lindivert_fd(handle), LINDIVERT_IOC_STATS, &value) < 0)
		return -1;

	struct lindivert_stats result = {
		.seen = value.seen,
		.matched = value.matched,
		.copied = value.copied,
		.dropped_full = value.dropped_full,
		.truncated = value.truncated,
		.wakeups = value.wakeups,
		.held = value.held,
		.resumed = value.resumed,
		.verdict_dropped = value.verdict_dropped,
		.expired = value.expired,
		.flushed = value.flushed,
		.dev_dropped = value.dev_dropped,
		.resume_lost = value.resume_lost,
		.pass_unsupported = value.pass_unsupported,
		.pass_limit = value.pass_limit,
		.held_now = value.held_now,
		.modified = value.modified,
		.mod_dropped = value.mod_dropped,
		.ct_detached = value.ct_detached,
		.injected = value.injected,
		.inject_failed = value.inject_failed,
	};
	*stats = result;
	return 0;
}
