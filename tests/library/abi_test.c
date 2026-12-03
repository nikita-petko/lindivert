#include "lindivert.h"

#include <errno.h>
#include <stdint.h>

int main(void)
{
	uint32_t version = 0x12345678;
	struct lindivert_stats stats = {.seen = 0x12345678};
	errno = 0;
	if (lindivert_get_abi_version(-1, 0) != -1 || errno != EINVAL)
		return 1;

	errno = 0;
	if (lindivert_get_abi_version(-1, &version) != -1 || errno != EBADF)
		return 2;
	if (version != 0x12345678)
		return 3;

	errno = 0;
	if (lindivert_get_stats(NULL, 0) != -1 || errno != EINVAL)
		return 4;

	errno = 0;
	if (lindivert_get_stats(NULL, &stats) != -1 || errno != EINVAL)
		return 5;
	if (stats.seen != 0x12345678)
		return 6;
	errno = 0;
	if (lindivert_fd(NULL) != -1 || errno != EINVAL)
		return 7;
	errno = 0;
	if (lindivert_receive(NULL, NULL, 0, NULL, NULL) != -1 || errno != EINVAL)
		return 8;
	lindivert_close(NULL);

	return 0;
}
