#include "lindivert.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

static void make_ipv4(uint8_t* packet, uint16_t total_length, uint8_t protocol)
{
	memset(packet, 0, total_length);
	packet[0] = 0x45;
	packet[2] = (uint8_t)(total_length >> 8);
	packet[3] = (uint8_t)total_length;
	packet[8] = 64;
	packet[9] = protocol;
}

int main(void)
{
	struct lindivert_parsed_packet parsed = {};
	struct lindivert_parsed_packet unchanged;
	uint8_t ipv4_tcp[40];
	uint8_t ipv6_ext_udp[56] = {};

	make_ipv4(ipv4_tcp, sizeof(ipv4_tcp), 6);
	ipv4_tcp[32] = 0x50;
	if (lindivert_parse_packet(ipv4_tcp, sizeof(ipv4_tcp), &parsed) != 0)
		return 1;
	if (parsed.ip_version != 4 || parsed.packet_length != sizeof(ipv4_tcp) ||
		parsed.ip_header_length != 20 || parsed.protocol != 6 ||
		parsed.transport_offset != 20 || parsed.transport_length != 20 ||
		parsed.flags != LINDIVERT_PARSE_F_HAS_TRANSPORT)
		return 2;

	ipv4_tcp[6] = 0x20; /* First fragment: transport header is present. */
	if (lindivert_parse_packet(ipv4_tcp, sizeof(ipv4_tcp), &parsed) != 0)
		return 3;
	if ((parsed.flags & (LINDIVERT_PARSE_F_FRAGMENTED | LINDIVERT_PARSE_F_HAS_TRANSPORT)) !=
		(LINDIVERT_PARSE_F_FRAGMENTED | LINDIVERT_PARSE_F_HAS_TRANSPORT))
		return 4;

	ipv4_tcp[6] = 0;
	ipv4_tcp[7] = 1; /* Non-initial fragment: no transport header is exposed. */
	if (lindivert_parse_packet(ipv4_tcp, sizeof(ipv4_tcp), &parsed) != 0)
		return 5;
	if (!(parsed.flags & LINDIVERT_PARSE_F_FRAGMENTED) ||
		(parsed.flags & LINDIVERT_PARSE_F_HAS_TRANSPORT))
		return 6;

	ipv6_ext_udp[0] = 0x60;
	ipv6_ext_udp[5] = 16;
	ipv6_ext_udp[6] = 0; /* Hop-by-hop options. */
	ipv6_ext_udp[40] = 17; /* UDP follows the extension header. */
	ipv6_ext_udp[48 + 4] = 0;
	ipv6_ext_udp[48 + 5] = 8;
	if (lindivert_parse_packet(ipv6_ext_udp, sizeof(ipv6_ext_udp), &parsed) != 0)
		return 7;
	if (parsed.ip_version != 6 || parsed.packet_length != sizeof(ipv6_ext_udp) ||
		parsed.ip_header_length != 40 || parsed.protocol != 17 ||
		parsed.transport_offset != 48 || parsed.transport_length != 8 ||
		parsed.flags != LINDIVERT_PARSE_F_HAS_TRANSPORT)
		return 8;

	unchanged = parsed;
	ipv4_tcp[0] = 0x44;
	errno = 0;
	if (lindivert_parse_packet(ipv4_tcp, sizeof(ipv4_tcp), &parsed) != -1 || errno != EINVAL)
		return 9;
	if (memcmp(&parsed, &unchanged, sizeof(parsed)) != 0)
		return 10;

	errno = 0;
	if (lindivert_parse_packet(ipv6_ext_udp, 20, &parsed) != -1 || errno != EMSGSIZE)
		return 11;
	if (memcmp(&parsed, &unchanged, sizeof(parsed)) != 0)
		return 12;

	errno = 0;
	if (lindivert_parse_packet(NULL, 0, &parsed) != -1 || errno != EINVAL)
		return 13;

	return 0;
}
