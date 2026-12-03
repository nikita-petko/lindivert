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
	if (lindivert_get_stats(-1, 0) != -1 || errno != EINVAL)
		return 4;

	errno = 0;
	if (lindivert_get_stats(-1, &stats) != -1 || errno != EBADF)
		return 5;
	if (stats.seen != 0x12345678)
		return 6;

	return 0;
}
