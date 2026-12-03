#include "lindivert.h"

#include <errno.h>
#include <stdint.h>

#ifndef EMSGSIZE
#define EMSGSIZE EINVAL
#endif
#ifndef EAFNOSUPPORT
#define EAFNOSUPPORT EINVAL
#endif

static uint16_t read_be16(const uint8_t* bytes)
{
	return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static int parse_transport(const uint8_t* packet, uint32_t end, uint32_t offset,
						   uint32_t protocol, struct lindivert_parsed_packet* parsed)
{
	uint32_t available;

	if (offset > end)
		return 0;
	available = end - offset;
	if (protocol == 6) {
		uint32_t header_length;
		if (available < 20)
			return 0;
		header_length = (uint32_t)(packet[offset + 12] >> 4) * 4;
		if (header_length < 20 || header_length > available)
			return 0;
	} else if (protocol == 17) {
		if (available < 8)
			return 0;
	} else {
		return 0;
	}

	parsed->transport_offset = offset;
	parsed->transport_length = available;
	parsed->flags |= LINDIVERT_PARSE_F_HAS_TRANSPORT;
	return 1;
}

static int parse_ipv4(const uint8_t* packet, uint32_t length, struct lindivert_parsed_packet* parsed)
{
	uint32_t header_length;
	uint32_t total_length;
	uint16_t fragment;

	if (length < 20) {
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

	parsed->packet_length = total_length;
	parsed->ip_header_length = header_length;
	parsed->ip_version = 4;
	parsed->protocol = packet[9];
	fragment = read_be16(packet + 6);
	if ((fragment & 0x3fff) != 0)
		parsed->flags |= LINDIVERT_PARSE_F_FRAGMENTED;
	if ((fragment & 0x1fff) == 0)
		parse_transport(packet, total_length, header_length, parsed->protocol, parsed);
	return 0;
}

static int parse_ipv6(const uint8_t* packet, uint32_t length, struct lindivert_parsed_packet* parsed)
{
	uint32_t payload_length;
	uint32_t total_length;
	uint32_t offset;
	uint32_t protocol;
	uint32_t fragment_offset = 0;

	if (length < 40) {
		errno = EMSGSIZE;
		return -1;
	}
	payload_length = read_be16(packet + 4);
	if (payload_length == 0 && length > 40)
		payload_length = length - 40;
	total_length = 40 + payload_length;
	if (total_length > length) {
		errno = EMSGSIZE;
		return -1;
	}

	parsed->packet_length = total_length;
	parsed->ip_header_length = 40;
	parsed->ip_version = 6;
	offset = 40;
	protocol = packet[6];
	for (;;) {
		uint32_t extension_length = 0;
		switch (protocol) {
		case 0:  /* Hop-by-hop options. */
		case 43: /* Routing. */
		case 60: /* Destination options. */
			if (offset > total_length || total_length - offset < 2)
				goto incomplete_extension;
			extension_length = ((uint32_t)packet[offset + 1] + 1) * 8;
			break;
		case 44: /* Fragment. */
			if (offset > total_length || total_length - offset < 8)
				goto incomplete_extension;
			if (packet[offset + 2] != 0 || (packet[offset + 3] & 0xf9) != 0)
				parsed->flags |= LINDIVERT_PARSE_F_FRAGMENTED;
			fragment_offset = ((uint32_t)packet[offset + 2] << 8) |
							  ((uint32_t)packet[offset + 3] & 0xf8);
			extension_length = 8;
			break;
		case 51: /* Authentication header. */
			if (offset > total_length || total_length - offset < 2)
				goto incomplete_extension;
			extension_length = ((uint32_t)packet[offset + 1] + 2) * 4;
			break;
		default:
			parsed->protocol = protocol;
			if (fragment_offset == 0)
				parse_transport(packet, total_length, offset, protocol, parsed);
			return 0;
		}
		if (extension_length > total_length - offset)
			goto incomplete_extension;
		protocol = packet[offset];
		offset += extension_length;
		continue;

incomplete_extension:
		parsed->protocol = protocol;
		return 0;
	}
}

int lindivert_parse_packet(const uint8_t* packet, uint32_t length, struct lindivert_parsed_packet* parsed)
{
	struct lindivert_parsed_packet result = {0};

	if (packet == NULL || parsed == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (length == 0) {
		errno = EMSGSIZE;
		return -1;
	}
	switch (packet[0] >> 4) {
	case 4:
		if (parse_ipv4(packet, length, &result) < 0)
			return -1;
		break;
	case 6:
		if (parse_ipv6(packet, length, &result) < 0)
			return -1;
		break;
	default:
		errno = EAFNOSUPPORT;
		return -1;
	}
	*parsed = result;
	return 0;
}
