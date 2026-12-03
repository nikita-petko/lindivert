#ifndef LINDIVERT_H_
#define LINDIVERT_H_

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct lindivert_handle lindivert_handle;
typedef struct lindivert_compiled_filter lindivert_compiled_filter;

enum lindivert_hook {
	LINDIVERT_HOOK_LOCAL_IN = 1,
	LINDIVERT_HOOK_FORWARD = 2,
	LINDIVERT_HOOK_LOCAL_OUT = 3,
};

#define LINDIVERT_FLAG_SNIFF 0x0001
#define LINDIVERT_FLAG_FORWARD_ONLY 0x0002
#define LINDIVERT_FLAG_INCLUDE_FORWARD 0x0004
#define LINDIVERT_FLAG_RECV_BLOCK 0x0008

#define LINDIVERT_SHUTDOWN_RECV 0x0001
#define LINDIVERT_SHUTDOWN_SEND 0x0002
#define LINDIVERT_SHUTDOWN_BOTH (LINDIVERT_SHUTDOWN_RECV | LINDIVERT_SHUTDOWN_SEND)

#define LINDIVERT_HOOK_MASK_LOCAL_IN 0x0001
#define LINDIVERT_HOOK_MASK_FORWARD 0x0002
#define LINDIVERT_HOOK_MASK_LOCAL_OUT 0x0004

#define LINDIVERT_PACKET_F_TRUNCATED 0x0001
#define LINDIVERT_PACKET_F_HELD 0x0002

#define LINDIVERT_PARSE_F_FRAGMENTED 0x0001
#define LINDIVERT_PARSE_F_HAS_TRANSPORT 0x0002

#define LINDIVERT_CHECKSUM_CALC_IP 0x0001
#define LINDIVERT_CHECKSUM_CALC_L4 0x0002
#define LINDIVERT_MAX_VERDICT_BATCH 4096
#define LINDIVERT_FILTER_ERROR_MESSAGE_MAX 256

enum lindivert_verdict_action {
	LINDIVERT_ACTION_RESUME = 1,
	LINDIVERT_ACTION_DROP = 2,
	LINDIVERT_ACTION_RESUME_MODIFIED = 3,
};

enum lindivert_param {
	LINDIVERT_PARAM_QUEUE_LENGTH = 1,
	LINDIVERT_PARAM_QUEUE_TIME = 2,
	LINDIVERT_PARAM_QUEUE_SIZE = 3,
	LINDIVERT_PARAM_MAX_HELD = 4,
	LINDIVERT_PARAM_HOLD_MODE = 5,
	LINDIVERT_PARAM_OVERFLOW = 6,
	LINDIVERT_PARAM_ONCLOSE = 7,
	LINDIVERT_PARAM_VERSION = 8,
};

enum lindivert_hold_mode {
	LINDIVERT_HOLD_MODE_SNIFF = 0,
	LINDIVERT_HOLD_MODE_HOLD = 1,
};

enum lindivert_overflow_policy {
	LINDIVERT_OVERFLOW_PASS = 1,
};

enum lindivert_onclose_policy {
	LINDIVERT_ONCLOSE_PASS = 1,
};

struct lindivert_packet {
	uint64_t id;
	uint64_t timestamp_ns;
	uint32_t length;
	uint32_t captured_length;
	uint32_t ifindex_in;
	uint32_t ifindex_out;
	uint16_t flags;
	uint8_t hook;
};

struct lindivert_parsed_packet {
	uint32_t packet_length;
	uint32_t ip_header_length;
	uint32_t transport_offset;
	uint32_t transport_length;
	uint32_t ip_version;
	uint32_t protocol;
	uint32_t flags;
};

struct lindivert_verdict_item {
	uint64_t id;
	enum lindivert_verdict_action action;
	const void* data;
	uint32_t length;
	uint32_t flags;
	int32_t status;
};

struct lindivert_open_options {
	uint32_t flags;
	int16_t priority;
	uint32_t slots;
	uint32_t slot_bytes;
	uint32_t hold_ms;
	uint32_t max_held;
};

struct lindivert_filter_error {
	uint32_t position;
	char message[LINDIVERT_FILTER_ERROR_MESSAGE_MAX];
};

struct lindivert_stats {
	uint64_t seen;		/* Packets that reached the hook. */
	uint64_t matched;	/* Packets that matched the filter. */
	uint64_t copied;	/* Packets published to the ring. */
	uint64_t dropped_full;	/* Matched packets passed because the ring was full. */
	uint64_t truncated;	/* Packets copied with captured length less than packet length. */
	uint64_t wakeups;	/* Reader wake-ups. */
	uint64_t held;		/* Packets stolen pending a verdict. */
	uint64_t resumed;	/* Held packets resumed normally. */
	uint64_t verdict_dropped; /* Held packets dropped by a verdict. */
	uint64_t expired;	/* Held packets resumed after their timeout. */
	uint64_t flushed;	/* Held packets resumed on SEND shutdown, stop, or close. */
	uint64_t dev_dropped;	/* Held packets dropped when their device disappeared. */
	uint64_t resume_lost;	/* Held packets that could not resume through the hook chain. */
	uint64_t pass_unsupported; /* Packets passed because they could not be held. */
	uint64_t pass_limit;	/* Packets passed because the hold limit or memory limit was reached. */
	uint64_t held_now;	/* Packets currently held. */
	uint64_t modified;	/* Held packets resumed with modified bytes. */
	uint64_t mod_dropped;	/* Modified packets dropped when modification failed. */
	uint64_t ct_detached;	/* Modified packets detached from their conntrack entry. */
	uint64_t injected;	/* Packets injected by this handle. */
	uint64_t inject_failed; /* Injection attempts that failed. */
};

int lindivert_get_abi_version(int fd, uint32_t* version);
int lindivert_shutdown(struct lindivert_handle* handle, uint32_t how);
int lindivert_getparam(const struct lindivert_handle* handle, enum lindivert_param param, uint64_t* value);
int lindivert_setparam(struct lindivert_handle* handle, enum lindivert_param param, uint64_t value);
int lindivert_parse_packet(const uint8_t* packet, uint32_t length, struct lindivert_parsed_packet* parsed);
int lindivert_calc_checksums(uint8_t* packet, uint32_t length);
uint16_t lindivert_ntohs(uint16_t value);
uint32_t lindivert_ntohl(uint32_t value);
uint16_t lindivert_htons(uint16_t value);
uint32_t lindivert_htonl(uint32_t value);
int lindivert_format_ipv4_address(const uint8_t address[4], char* buffer, size_t capacity);
int lindivert_format_ipv6_address(const uint8_t address[16], char* buffer, size_t capacity);
int lindivert_compile_filter(const char* filter,
							 uint32_t flags,
							 lindivert_compiled_filter** compiled_filter,
							 struct lindivert_filter_error* filter_error);
int lindivert_eval_filter(const lindivert_compiled_filter* compiled_filter,
						  const void* packet,
						  const struct lindivert_packet* metadata,
						  int* matches);
int lindivert_format_filter(const lindivert_compiled_filter* compiled_filter,
							char* buffer,
							size_t capacity,
							size_t* length);
void lindivert_free_filter(lindivert_compiled_filter* compiled_filter);
struct lindivert_handle* lindivert_open(const char* filter,
										const struct lindivert_open_options* options,
										struct lindivert_filter_error* filter_error);
int lindivert_validate_filter(const char* filter, uint32_t flags, struct lindivert_filter_error* filter_error);
int lindivert_fd(const struct lindivert_handle* handle);
int lindivert_get_hooks(const struct lindivert_handle* handle, uint32_t* hooks);
int lindivert_receive(struct lindivert_handle* handle,
					  void* buffer,
					  size_t capacity,
					  size_t* length,
					  struct lindivert_packet* packet);
int lindivert_verdict_batch(struct lindivert_handle* handle,
							struct lindivert_verdict_item* items,
							size_t count);
int lindivert_resume(struct lindivert_handle* handle, uint64_t id);
int lindivert_resume_modified(struct lindivert_handle* handle,
							  uint64_t id,
							  const void* packet,
							  uint32_t length,
							  uint32_t flags);
int lindivert_inject(struct lindivert_handle* handle,
					 const void* packet,
					 uint32_t length,
					 uint32_t ifindex,
					 uint32_t flags);
int lindivert_drop(struct lindivert_handle* handle, uint64_t id);
void lindivert_close(struct lindivert_handle* handle);
int lindivert_get_stats(const struct lindivert_handle* handle, struct lindivert_stats* stats);

#ifdef __cplusplus
}
#endif

#endif
