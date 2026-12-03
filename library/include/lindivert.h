#ifndef LINDIVERT_H_
#define LINDIVERT_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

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
	uint64_t flushed;	/* Held packets resumed on stop or close. */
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
int lindivert_get_stats(int fd, struct lindivert_stats* stats);

#ifdef __cplusplus
}
#endif

#endif
