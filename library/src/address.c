#include "lindivert.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef EIO
#define EIO EINVAL
#endif
#ifndef ENOSPC
#define ENOSPC EINVAL
#endif

static int host_is_little_endian(void)
{
	const uint16_t value = 1;
	return *(const uint8_t*)&value == 1;
}

uint16_t lindivert_ntohs(uint16_t value)
{
	if (!host_is_little_endian())
		return value;
	return (uint16_t)((value << 8) | (value >> 8));
}

uint32_t lindivert_ntohl(uint32_t value)
{
	if (!host_is_little_endian())
		return value;
	return ((value & 0x000000ffu) << 24) | ((value & 0x0000ff00u) << 8) |
		   ((value & 0x00ff0000u) >> 8) | ((value & 0xff000000u) >> 24);
}

uint16_t lindivert_htons(uint16_t value)
{
	return lindivert_ntohs(value);
}

uint32_t lindivert_htonl(uint32_t value)
{
	return lindivert_ntohl(value);
}

int lindivert_format_ipv4_address(const uint8_t address[4], char* buffer, size_t capacity)
{
	char formatted[16];
	int length;

	if (address == NULL || buffer == NULL) {
		errno = EINVAL;
		return -1;
	}
	length = snprintf(formatted, sizeof(formatted), "%u.%u.%u.%u",
					  (unsigned)address[0], (unsigned)address[1],
					  (unsigned)address[2], (unsigned)address[3]);
	if (length < 0) {
		errno = EIO;
		return -1;
	}
	if ((size_t)length + 1 > capacity) {
		errno = ENOSPC;
		return -1;
	}
	memcpy(buffer, formatted, (size_t)length + 1);
	return 0;
}

int lindivert_format_ipv6_address(const uint8_t address[16], char* buffer, size_t capacity)
{
	char formatted[40];
	int length;

	if (address == NULL || buffer == NULL) {
		errno = EINVAL;
		return -1;
	}
	length = snprintf(formatted, sizeof(formatted),
					  "%02x%02x:%02x%02x:%02x%02x:%02x%02x:"
					  "%02x%02x:%02x%02x:%02x%02x:%02x%02x",
					  (unsigned)address[0], (unsigned)address[1],
					  (unsigned)address[2], (unsigned)address[3],
					  (unsigned)address[4], (unsigned)address[5],
					  (unsigned)address[6], (unsigned)address[7],
					  (unsigned)address[8], (unsigned)address[9],
					  (unsigned)address[10], (unsigned)address[11],
					  (unsigned)address[12], (unsigned)address[13],
					  (unsigned)address[14], (unsigned)address[15]);
	if (length < 0) {
		errno = EIO;
		return -1;
	}
	if ((size_t)length + 1 > capacity) {
		errno = ENOSPC;
		return -1;
	}
	memcpy(buffer, formatted, (size_t)length + 1);
	return 0;
}
