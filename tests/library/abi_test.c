#include "lindivert.h"

#include <errno.h>
#include <stdint.h>

int main(void)
{
	uint32_t version = 0x12345678;
	errno = 0;
	if (lindivert_get_abi_version(-1, 0) != -1 || errno != EINVAL)
		return 1;

	errno = 0;
	if (lindivert_get_abi_version(-1, &version) != -1 || errno != EBADF)
		return 2;
	if (version != 0x12345678)
		return 3;

	return 0;
}
