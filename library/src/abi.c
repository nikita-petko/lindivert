#include "lindivert.h"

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
