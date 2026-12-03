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
	packet[12] = 192;
	packet[14] = 2;
	packet[15] = 1;
	packet[16] = 198;
	packet[17] = 51;
	packet[18] = 100;
	packet[19] = 2;
}

static uint64_t sum_words(const uint8_t* data, uint32_t length, uint64_t sum)
{
	while (length >= 2) {
		sum += ((uint16_t)data[0] << 8) | data[1];
		data += 2;
		length -= 2;
	}
	if (length != 0)
		sum += (uint16_t)data[0] << 8;
	return sum;
}

static int checksum_valid(const uint8_t* data, uint32_t length, uint64_t sum)
{
	sum = sum_words(data, length, sum);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum == 0xffff;
}

int main(void)
{
	uint32_t version = 0x12345678;
	struct lindivert_stats stats = {.seen = 0x12345678};
	struct lindivert_verdict_item verdict = {.id = 7, .action = LINDIVERT_ACTION_RESUME, .status = 1234};
	struct lindivert_filter_error filter_error = {};
	struct lindivert_open_options open_options = {};
	lindivert_compiled_filter* compiled_filter = NULL;
	struct lindivert_packet filter_metadata = {};
	uint8_t udp[28];
	uint8_t tcp[40];
	uint8_t malformed[28];
	uint8_t original[28];
	uint8_t filter_packet[40];
	char formatted_filter[128] = {};
	char short_buffer[4] = {'x', 'x', 'x', 'x'};
	uint32_t hooks = 0;
	uint64_t param_value = 0x12345678;
	size_t formatted_length = 0;
	int matches = 0;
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
	if (lindivert_getparam(NULL, LINDIVERT_PARAM_QUEUE_TIME, &param_value) != -1 || errno != EINVAL)
		return 22;
	if (param_value != 0x12345678)
		return 23;
	errno = 0;
	if (lindivert_setparam(NULL, LINDIVERT_PARAM_QUEUE_TIME, 1) != -1 || errno != EINVAL)
		return 24;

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
	errno = 0;
	if (lindivert_inject(NULL, "x", 1, 1, 0) != -1 || errno != EINVAL)
		return 37;
	errno = 0;
	if (lindivert_get_hooks(NULL, &hooks) != -1 || errno != EINVAL)
		return 14;
	if (lindivert_validate_filter("udp", 0, &filter_error) != 0)
		return 15;
	if (lindivert_validate_filter("udp", LINDIVERT_FLAG_RECV_BLOCK, &filter_error) != 0)
		return 49;
	errno = 0;
	if (lindivert_validate_filter("nonsense", 0, &filter_error) != -1 || errno != EINVAL)
		return 16;
	if (filter_error.message[0] == '\0')
		return 17;
	errno = 0;
	if (lindivert_validate_filter("udp", LINDIVERT_FLAG_FORWARD_ONLY | LINDIVERT_FLAG_INCLUDE_FORWARD, &filter_error) != -1 ||
		errno != EINVAL)
		return 18;
	errno = 0;
	if (lindivert_open(NULL, &open_options, &filter_error) != NULL || errno != EINVAL)
		return 19;
	if (filter_error.message[0] == '\0')
		return 20;
	if (lindivert_compile_filter(" ( tcp.Syn && tcp.DstPort == 80 ) ",
								 0,
								 &compiled_filter,
								 &filter_error) != 0 ||
		filter_error.message[0] != '\0')
		return 38;
	if (lindivert_format_filter(compiled_filter, NULL, 0, &formatted_length) != 0 ||
		formatted_length != strlen("tcp.Syn and tcp.DstPort == 80"))
		return 39;
	if (lindivert_format_filter(compiled_filter, formatted_filter, sizeof(formatted_filter), &formatted_length) != 0 ||
		strcmp(formatted_filter, "tcp.Syn and tcp.DstPort == 80") != 0)
		return 40;
	formatted_length = 0;
	errno = 0;
	if (lindivert_format_filter(compiled_filter, short_buffer, sizeof(short_buffer), &formatted_length) != -1 ||
		errno != ENOSPC || formatted_length != strlen(formatted_filter) || short_buffer[0] != 'x')
		return 41;

	make_ipv4(filter_packet, sizeof(filter_packet), 6);
	filter_packet[22] = 0;
	filter_packet[23] = 80;
	filter_packet[32] = 0x50;
	filter_packet[33] = 0x02;
	filter_metadata.length = sizeof(filter_packet);
	filter_metadata.captured_length = sizeof(filter_packet);
	filter_metadata.hook = LINDIVERT_HOOK_LOCAL_IN;
	if (lindivert_eval_filter(compiled_filter, filter_packet, &filter_metadata, &matches) != 0 || matches != 1)
		return 42;
	filter_metadata.hook = LINDIVERT_HOOK_FORWARD;
	matches = 1;
	if (lindivert_eval_filter(compiled_filter, filter_packet, &filter_metadata, &matches) != 0 || matches != 0)
		return 43;
	matches = 0x1234;
	errno = 0;
	if (lindivert_eval_filter(NULL, filter_packet, &filter_metadata, &matches) != -1 || errno != EINVAL ||
		matches != 0x1234)
		return 44;
	lindivert_free_filter(compiled_filter);
	compiled_filter = NULL;
	errno = 0;
	if (lindivert_compile_filter("unsupported", 0, &compiled_filter, &filter_error) != -1 ||
		errno != EINVAL || compiled_filter != NULL || filter_error.position != 0 ||
		filter_error.message[0] == '\0')
		return 45;
	if (lindivert_compile_filter("!(ip.Addr == 192.0.2.1 or tcp.Syn) and udp.DstPort != 53",
								 0,
								 &compiled_filter,
								 &filter_error) != 0)
		return 46;
	if (lindivert_format_filter(compiled_filter, formatted_filter, sizeof(formatted_filter), &formatted_length) != 0 ||
		strcmp(formatted_filter, "!(ip.Addr == 192.0.2.1 or tcp.Syn) and !udp.DstPort == 53") != 0)
		return 47;
	lindivert_free_filter(compiled_filter);
	compiled_filter = NULL;
	if (lindivert_compile_filter(formatted_filter, 0, &compiled_filter, &filter_error) != 0)
		return 48;
	lindivert_free_filter(compiled_filter);
	lindivert_free_filter(NULL);
	errno = 0;
	if (lindivert_shutdown(NULL, LINDIVERT_SHUTDOWN_RECV) != -1 || errno != EINVAL)
		return 21;
	lindivert_close(NULL);

	make_ipv4(udp, (uint16_t)sizeof(udp), 17);
	udp[20] = 0x30;
	udp[21] = 0x39;
	udp[22] = 0;
	udp[23] = 53;
	udp[25] = 8;
	if (lindivert_calc_checksums(udp, sizeof(udp)) != 0)
		return 25;
	if (!checksum_valid(udp, 20, 0))
		return 26;
	if (!checksum_valid(udp + 20, 8, sum_words(udp + 12, 8, 17 + 8)))
		return 27;

	make_ipv4(tcp, (uint16_t)sizeof(tcp), 6);
	tcp[20] = 0x30;
	tcp[21] = 0x39;
	tcp[22] = 0;
	tcp[23] = 80;
	tcp[32] = 0x50;
	if (lindivert_calc_checksums(tcp, sizeof(tcp)) != 0)
		return 28;
	if (!checksum_valid(tcp, 20, 0))
		return 29;
	if (!checksum_valid(tcp + 20, 20, sum_words(tcp + 12, 8, 6 + 20)))
		return 30;

	memcpy(malformed, udp, sizeof(malformed));
	malformed[0] = 0x44;
	memcpy(original, malformed, sizeof(original));
	errno = 0;
	if (lindivert_calc_checksums(malformed, sizeof(malformed)) != -1 || errno != EINVAL)
		return 31;
	if (memcmp(malformed, original, sizeof(malformed)) != 0)
		return 32;

	memcpy(malformed, udp, sizeof(malformed));
	malformed[0] = 0x65;
	memcpy(original, malformed, sizeof(original));
	errno = 0;
	if (lindivert_calc_checksums(malformed, sizeof(malformed)) != -1 || errno != EAFNOSUPPORT)
		return 33;
	if (memcmp(malformed, original, sizeof(malformed)) != 0)
		return 34;

	make_ipv4(udp, (uint16_t)sizeof(udp), 17);
	udp[6] = 0x20;
	if (lindivert_calc_checksums(udp, sizeof(udp)) != 0 || !checksum_valid(udp, 20, 0))
		return 35;
	if (udp[26] != 0 || udp[27] != 0)
		return 36;

	return 0;
}
