#include "lindivert.h"

#include <errno.h>
#include <stdint.h>

static uint16_t read_be16(const uint8_t* bytes)
{
	return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static void write_be16(uint8_t* bytes, uint16_t value)
{
	bytes[0] = (uint8_t)(value >> 8);
	bytes[1] = (uint8_t)value;
}

static uint32_t sum_words(const uint8_t* bytes, uint32_t length, uint64_t sum)
{
	while (length >= 2) {
		sum += read_be16(bytes);
		bytes += 2;
		length -= 2;
	}
	if (length != 0)
		sum += (uint16_t)bytes[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint32_t)sum;
}

static uint16_t checksum(const uint8_t* bytes, uint32_t length, uint64_t sum)
{
	return (uint16_t)~sum_words(bytes, length, sum);
}

int lindivert_calc_checksums(uint8_t* packet, uint32_t length)
{
	uint32_t header_length;
	uint32_t total_length;
	uint32_t segment_length;
	uint8_t protocol;
	uint16_t fragment;
	uint16_t ip_checksum;
	uint16_t l4_checksum = 0;
	uint32_t l4_length = 0;
	uint32_t l4_checksum_offset = 0;
	uint8_t* segment = NULL;

	if (packet == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (length < 20) {
		errno = EMSGSIZE;
		return -1;
	}
	if ((packet[0] >> 4) != 4) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	if (length > UINT16_MAX) {
		errno = EMSGSIZE;
		return -1;
	}

	header_length = (uint32_t)(packet[0] & 0x0f) * 4;
	if (header_length < 20) {
		errno = EINVAL;
		return -1;
	}
	if (header_length > length) {
		errno = EMSGSIZE;
		return -1;
	}
	total_length = read_be16(packet + 2);
	if (total_length == 0)
		total_length = length;
	if (total_length < header_length) {
		errno = EINVAL;
		return -1;
	}
	if (total_length > length) {
		errno = EMSGSIZE;
		return -1;
	}

	protocol = packet[9];
	fragment = read_be16(packet + 6);
	segment_length = total_length - header_length;
	if ((fragment & 0x3fff) == 0 && (protocol == 6 || protocol == 17)) {
		segment = packet + header_length;
		l4_length = segment_length;
		l4_checksum_offset = protocol == 6 ? 16 : 6;
		if (protocol == 6) {
			if (segment_length < 20 || (uint32_t)(segment[12] >> 4) * 4 < 20 ||
				(uint32_t)(segment[12] >> 4) * 4 > segment_length) {
				errno = EINVAL;
				return -1;
			}
		} else {
			if (segment_length < 8) {
				errno = EINVAL;
				return -1;
			}
			l4_length = read_be16(segment + 4);
			if (l4_length < 8 || l4_length > segment_length) {
				errno = EINVAL;
				return -1;
			}
		}
	}

	packet[10] = 0;
	packet[11] = 0;
	ip_checksum = checksum(packet, header_length, 0);
	write_be16(packet + 10, ip_checksum);

	if (segment != NULL) {
		uint64_t sum = sum_words(packet + 12, 8, 0);

		sum += protocol;
		sum += l4_length;
		segment[l4_checksum_offset] = 0;
		segment[l4_checksum_offset + 1] = 0;
		l4_checksum = checksum(segment, l4_length, sum);
		if (protocol == 17 && l4_checksum == 0)
			l4_checksum = 0xffff;
		write_be16(segment + l4_checksum_offset, l4_checksum);
	}
	return 0;
}
