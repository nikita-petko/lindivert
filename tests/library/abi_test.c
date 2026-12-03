#include "lindivert.h"

#include <errno.h>
#include <stdint.h>

int main(void)
{
	uint32_t version = 0x12345678;
	struct lindivert_stats stats = {.seen = 0x12345678};
	struct lindivert_verdict_item verdict = {.id = 7, .action = LINDIVERT_ACTION_RESUME, .status = 1234};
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
	errno = 0;
	if (lindivert_verdict_batch(NULL, &verdict, 1) != -1 || errno != EINVAL)
		return 9;
	if (verdict.status != 1234)
		return 10;
	errno = 0;
	if (lindivert_resume(NULL, 7) != -1 || errno != EINVAL)
		return 11;
	errno = 0;
	if (lindivert_resume_modified(NULL, 7, "x", 1, 0) != -1 || errno != EINVAL)
		return 12;
	errno = 0;
	if (lindivert_drop(NULL, 7) != -1 || errno != EINVAL)
		return 13;
	lindivert_close(NULL);

	return 0;
}
