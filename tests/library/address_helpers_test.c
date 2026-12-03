#include "lindivert.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

int main(void)
{
	const uint8_t ipv4[4] = {192, 0, 2, 1};
	const uint8_t ipv6[16] = {0x20, 0x01, 0, 0, 0, 0, 0, 0,
							  0, 0, 0, 0, 0, 0, 0, 1};
	const uint8_t network16[2] = {0x12, 0x34};
	const uint8_t network32[4] = {0x12, 0x34, 0x56, 0x78};
	uint16_t value16;
	uint32_t value32;
	char formatted[40];
	char unchanged[40];

	memcpy(&value16, network16, sizeof(value16));
	memcpy(&value32, network32, sizeof(value32));
	if (lindivert_ntohs(value16) != 0x1234 || lindivert_htons(0x1234) != value16)
		return 1;
	if (lindivert_ntohl(value32) != 0x12345678 || lindivert_htonl(0x12345678) != value32)
		return 2;

	if (lindivert_format_ipv4_address(ipv4, formatted, sizeof(formatted)) != 0 ||
		strcmp(formatted, "192.0.2.1") != 0)
		return 3;
	if (lindivert_format_ipv6_address(ipv6, formatted, sizeof(formatted)) != 0 ||
		strcmp(formatted, "2001:0000:0000:0000:0000:0000:0000:0001") != 0)
		return 4;

	memset(formatted, 0x5a, sizeof(formatted));
	memcpy(unchanged, formatted, sizeof(formatted));
	errno = 0;
	if (lindivert_format_ipv6_address(ipv6, formatted, 39) != -1 || errno != ENOSPC)
		return 5;
	if (memcmp(formatted, unchanged, sizeof(formatted)) != 0)
		return 6;

	errno = 0;
	if (lindivert_format_ipv4_address(NULL, formatted, sizeof(formatted)) != -1 || errno != EINVAL)
		return 7;

	return 0;
}
