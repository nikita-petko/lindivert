/*
 * ABI of /dev/lindivert, shared by the kernel module and user space (only <linux/...> uapi headers are used).
 *
 * What it covers: the LOCAL_IN, LOCAL_OUT and FORWARD hooks (per handle), a filter program per handle (SET_PROGRAM, or the 5-tuple of
 * SET_FILTER, which is turned into a program). A handle either sniffs (copies matching packets into the ring and lets them go) or holds
 * (copies them into the ring and steals the original until user space gives a verdict: resume, resume with new bytes, or drop). Handles
 * have a priority and form a chain; a handle can also inject packets of its own.
 *
 * STABLE: this is ABI version 1, and what is in this file does not change within a version. The rules:
 *  - Struct layouts, field meanings, ioctl numbers, constants and limits stay as they are. The sizes and the ioctl numbers are asserted
 *    at the end of this file, in the module and in user space alike, so a change cannot be made by accident.
 *  - What may be added without a new version is what a program that does not ask for it can never meet: a new ioctl, a new flag or enum
 *    value, a new filter operation or source. The kernel refuses what it does not know (EINVAL for a flag, an operation or a source, ENOTTY
 *    for an ioctl), which is how user space finds out whether a feature exists.
 *  - Every field marked reserved, and every field a request does not use, has to be zero and is refused otherwise. That is what keeps
 *    them free to get a meaning later.
 *  - A struct that is the argument of an ioctl cannot grow (its size is part of the number): growth takes a new ioctl, the old one stays.
 *    lindivert_abi_stats has reserved room for counters.
 *  - Anything else is a new LINDIVERT_ABI_VERSION. User space refuses a module whose version is not the one it was built for.
 */
#ifndef LINDIVERT_ABI_H_
#define LINDIVERT_ABI_H_

#include <linux/ioctl.h>
#include <linux/types.h>

#define LINDIVERT_DEVICE_NAME "lindivert"
#define LINDIVERT_ABI_VERSION 1

/* A packet filter: every field is a wildcard when zero. Addresses and ports are in network byte order. */
struct lindivert_tuple {
	__u8	proto;		/* IPPROTO_TCP / IPPROTO_UDP, 0 = any */
	__u8	reserved[3];	/* must be 0 */
	__be32	saddr;
	__be32	daddr;
	__be16	sport;
	__be16	dport;
};

/* lindivert_open_args.flags */
#define LINDIVERT_OPEN_HOLD		0x1	/* steal matching packets until a verdict (default: copy and let them go) */
/* The hooks the handle is attached to when it is started (default: FORWARD only). Programs tell the hooks apart by LINDIVERT_SRC_HOOK. */
#define LINDIVERT_OPEN_LOCAL_IN	0x2	/* packets for this host: NF_INET_LOCAL_IN */
#define LINDIVERT_OPEN_LOCAL_OUT	0x4	/* packets from this host: NF_INET_LOCAL_OUT */
#define LINDIVERT_OPEN_FORWARD	0x8	/* packets routed through this host: NF_INET_FORWARD */

/* LINDIVERT_IOC_OPEN: sizes the ring. `slots` is a power of two, `slot_bytes` a multiple of 16. */
struct lindivert_open_args {
	__u32	slots;		/* in:  64 .. 1048576 */
	__u32	slot_bytes;	/* in:  128 .. 65536, includes the 48-byte slot header */
	__u32	flags;		/* in:  LINDIVERT_OPEN_* */
	__s32	priority;	/* in:  -30000 .. 30000, higher is served first (as in WinDivert); handles of a namespace form a chain in
				 *      this order; handles of equal priority are served in the order they were started */
	__u64	data_bytes;	/* out: length of the read-only data mapping (offset 0) */
	__u64	cons_offset;	/* out: mmap offset of the consumer page (writable, one page) */
	__u32	hdr_bytes;	/* out: size of the header area in front of the slots (a page) */
	__u32	hold_ms;	/* in:  HOLD handles: resume a held packet nobody gave a verdict for after this long (the fail-open horizon);
				 *      0 = the module parameter hold_ms, at most LINDIVERT_MAX_HOLD_MS */
	__u32	max_held;	/* in:  HOLD handles: most packets held at once, further ones pass unheld; 0 = the module parameter max_held,
				 *      at most LINDIVERT_MAX_HELD */
	__u32	reserved3;	/* in:  must be 0 */
};
#define LINDIVERT_MAX_HOLD_MS	600000
#define LINDIVERT_MAX_HELD		65536

/* LINDIVERT_IOC_GET_PARAM / LINDIVERT_IOC_SET_PARAM */
#define LINDIVERT_PARAM_ID_QUEUE_LENGTH	1
#define LINDIVERT_PARAM_ID_QUEUE_TIME	2
#define LINDIVERT_PARAM_ID_QUEUE_SIZE	3
#define LINDIVERT_PARAM_ID_MAX_HELD	4
#define LINDIVERT_PARAM_ID_HOLD_MODE	5
#define LINDIVERT_PARAM_ID_OVERFLOW	6
#define LINDIVERT_PARAM_ID_ONCLOSE	7
#define LINDIVERT_PARAM_ID_VERSION	8
#define LINDIVERT_PARAM_VALUE_PASS	1
#define LINDIVERT_PARAM_VALUE_SNIFF	0
#define LINDIVERT_PARAM_VALUE_HOLD	1

struct lindivert_param_args {
	__u32	param;
	__u32	reserved;
	__u64	value;
};

struct lindivert_abi_stats {
	__u64	seen;		/* packets that reached the hook */
	__u64	matched;	/* ... and matched the filter */
	__u64	copied;		/* ... and were published to the ring */
	__u64	dropped_full;	/* matched but the ring had no free slot (the packet was let through) */
	__u64	truncated;	/* copied with caplen < len */
	__u64	wakeups;	/* wake_up() calls made for the reader (batched: far fewer than `copied`) */
	/* HOLD handles */
	__u64	held;		/* packets stolen */
	__u64	resumed;	/* held packets resumed by a RESUME verdict */
	__u64	verdict_dropped;/* held packets dropped by a DROP verdict */
	__u64	expired;	/* held packets resumed because nobody answered within hold_ms */
	__u64	flushed;	/* held packets resumed on SEND shutdown, stop, or close */
	__u64	dev_dropped;	/* held packets dropped because their network device went away */
	__u64	resume_lost;	/* held packets dropped because the hook chain could not be resumed */
	__u64	pass_unsupported;/* matched but not held (owned by a socket, no route, segmentation failed): let through */
	__u64	pass_limit;	/* matched but not held because max_held was reached or memory was short: let through */
	__u64	held_now;	/* gauge: packets held right now */
	/* modify and inject */
	__u64	modified;	/* held packets resumed with new bytes */
	__u64	mod_dropped;	/* held packets dropped because a modification could not be applied (no memory, no route) */
	__u64	ct_detached;	/* modified packets whose 5-tuple changed: their connection tracking entry was detached */
	__u64	injected;	/* packets injected by this handle */
	__u64	inject_failed;
	__u64	reserved[8];	/* room for counters to come; always 0 (a struct that has to grow would need a new ioctl number) */
};

/* LINDIVERT_IOC_VERDICT: gives verdicts for held packets in one call */
#define LINDIVERT_V_RESUME		1	/* continue through the remaining hooks as if the packet had never been held */
#define LINDIVERT_V_DROP		2
#define LINDIVERT_V_RESUME_MOD	3	/* continue with the packet replaced by data[len] (a whole IPv4 packet) */

/* LINDIVERT_IOC_SHUTDOWN directions */
#define LINDIVERT_SHUTDOWN_F_RECV	0x1
#define LINDIVERT_SHUTDOWN_F_SEND	0x2

/* lindivert_verdict.flags and lindivert_inject_args.flags */
#define LINDIVERT_CALC_IP		0x1	/* recompute the IPv4 header checksum */
#define LINDIVERT_CALC_L4		0x2	/* recompute the TCP/UDP checksum (not for fragments) and drop any offload state */

struct lindivert_verdict {
	__u64	id;		/* lindivert_slot_hdr.id */
	__u32	verdict;	/* LINDIVERT_V_* */
	__u32	status;		/* out: 0, or an errno. ENOENT: no such held packet (already resumed, dropped or expired).
				 *      EINVAL: nothing was done and the packet stays held (an unknown verdict, a field a verdict does not use
				 *      that is not 0, or for RESUME_MOD bad bytes: not IPv4, lengths that do not fit) */
	__u64	data;		/* RESUME_MOD: user pointer to the packet; must be 0 for RESUME and DROP */
	__u32	len;		/* RESUME_MOD: bytes at `data`, at most LINDIVERT_MAX_PACKET; bytes beyond the IP total length are ignored; 0 for RESUME and DROP */
	__u32	flags;		/* RESUME_MOD: LINDIVERT_CALC_*; 0 for RESUME and DROP */
};
#define LINDIVERT_MAX_PACKET	65535

struct lindivert_verdict_args {
	__u64	items;		/* user pointer to struct lindivert_verdict[count] */
	__u32	count;		/* 1 .. LINDIVERT_MAX_VERDICTS */
	__u32	reserved;
};
#define LINDIVERT_MAX_VERDICTS	4096

/*
 * LINDIVERT_IOC_INJECT: delivers a packet that never went through the stack as if it had been received on `ifindex`: it goes
 * through PREROUTING, routing and, when it is forwarded, the FORWARD hooks. The injecting handle's own hook and every handle of
 * a higher or equal priority skip it; handles of a lower priority see it (WinDivert's "injected packets are diverted to the next priority
 * handle"). The handle must be started. The skip is by CPU and covers the synchronous part of the call, so it does not hold when
 * receive packet steering moves the packet to another CPU.
 */
struct lindivert_inject_args {
	__u64	data;		/* user pointer to the IPv4 packet */
	__u32	len;
	__u32	flags;		/* LINDIVERT_CALC_* */
	__u32	ifindex;	/* the interface it is received on, in the caller's network namespace */
	__u32	reserved;
};

/*
 * Filter programs. A program is a disjunction of clauses, each a conjunction of tests, as the user-space compiler produces from a
 * WinDivert-style filter string. Layout: an array of instructions executed from index 0; a test that holds goes on to the next
 * instruction, one that does not (or whose field is absent) jumps FORWARD to `fail`, which is the first instruction of the next
 * clause; ACCEPT ends the program with a match; running off the end means no match. Jumps only go forward, so every program
 * terminates within LINDIVERT_MAX_INSNS steps, and the kernel verifies that (and the rest below) before it accepts a program.
 *
 * Values are host-order integers: addresses as 0x0A0A0102 for 10.10.1.2, ports as 80. A field of a protocol the packet does not
 * have (a TCP port of a UDP packet, any L4 field of a later fragment or of a header cut short) is absent and every test of it fails,
 * whether it is ==, != or a range. Everything is read from the first LINDIVERT_VM_PREFIX bytes of the IP packet.
 */
#define LINDIVERT_MAX_INSNS		4096
#define LINDIVERT_MAX_SETS		64
#define LINDIVERT_MAX_SET_ELEMS	65536		/* per set (a port set counts its ranges) */
#define LINDIVERT_MAX_TOTAL_ELEMS	(1U << 20)	/* over all sets of a program */
#define LINDIVERT_VM_PREFIX		256

struct lindivert_insn {
	__u16	op;		/* LINDIVERT_OP_* */
	__u16	fail;		/* where to continue when the test fails: index > this one, <= n_insns (n_insns = no match) */
	__u16	src;		/* LINDIVERT_SRC_*: the value a test looks at */
	__u16	k;		/* RAW_BYTE and *_PAYLOAD_BYTE: the offset, < LINDIVERT_VM_PREFIX; zero otherwise */
	__u32	a;		/* the value to compare with, the mask, the lower bound or the set number */
	__u32	b;		/* MASK_EQ: the value the masked field must have; RANGE: the upper bound; zero otherwise */
};

#define LINDIVERT_OP_ACCEPT		1	/* the packet matches (all other fields zero) */
#define LINDIVERT_OP_EQ		2	/* src == a */
#define LINDIVERT_OP_NE		3
#define LINDIVERT_OP_LT		4
#define LINDIVERT_OP_LE		5
#define LINDIVERT_OP_GT		6
#define LINDIVERT_OP_GE		7
#define LINDIVERT_OP_MASK_EQ	8	/* (src & a) == b */
#define LINDIVERT_OP_RANGE		9	/* a <= src <= b */
#define LINDIVERT_OP_IN_SET		10	/* src is in set number a */
#define LINDIVERT_OP_NOT_IN_SET	11	/* src is present and not in set number a */

#define LINDIVERT_SRC_IP_PROTO	1
#define LINDIVERT_SRC_IP_SRC	2
#define LINDIVERT_SRC_IP_DST	3
#define LINDIVERT_SRC_IP_TTL	4
#define LINDIVERT_SRC_IP_TOTLEN	5
#define LINDIVERT_SRC_IP_FRAG	6	/* the flags and fragment offset word, masked with 0x3fff (more-fragments and offset) */
#define LINDIVERT_SRC_RAW_BYTE	7	/* byte k of the IP packet */
#define LINDIVERT_SRC_TCP_SPORT	10
#define LINDIVERT_SRC_TCP_DPORT	11
#define LINDIVERT_SRC_UDP_SPORT	12
#define LINDIVERT_SRC_UDP_DPORT	13
#define LINDIVERT_SRC_TCP_FLAGS	14
#define LINDIVERT_SRC_TCP_PAYLOAD_BYTE	15	/* byte k of the TCP payload (absent when it lies beyond the prefix or the packet) */
#define LINDIVERT_SRC_UDP_PAYLOAD_BYTE	16
#define LINDIVERT_SRC_TCP_PAYLOAD_LEN	17
#define LINDIVERT_SRC_UDP_PAYLOAD_LEN	18
#define LINDIVERT_SRC_IN_IFINDEX	30
#define LINDIVERT_SRC_OUT_IFINDEX	31
#define LINDIVERT_SRC_MARK		32
#define LINDIVERT_SRC_OUTBOUND	33	/* 1 on the FORWARD and LOCAL_OUT hooks, where a packet counts as outbound */
#define LINDIVERT_SRC_LOOPBACK	34
#define LINDIVERT_SRC_PKT_LEN	35	/* the whole packet's length, not only the prefix */
#define LINDIVERT_SRC_HOOK		36	/* the netfilter hook the packet is at: 1 LOCAL_IN, 2 FORWARD, 3 LOCAL_OUT */

#define LINDIVERT_SET_IPV4		1	/* n addresses, sorted ascending without duplicates */
#define LINDIVERT_SET_PORTS		2	/* n ranges as (lo, hi) pairs of u32, ascending, not overlapping, hi <= 65535 */

struct lindivert_set_desc {
	__u32	kind;		/* LINDIVERT_SET_* */
	__u32	n;
	__u64	elems;		/* user pointer to n u32 (IPv4) or 2n u32 (ports) */
};

/* LINDIVERT_IOC_SET_PROGRAM: replaces the handle's program atomically, also while it is started (packets in flight see the old or
 * the new program, never a mixture). The program is copied, then verified; nothing about it is trusted. */
struct lindivert_program_args {
	__u64	insns;		/* user pointer to struct lindivert_insn[n_insns]; n_insns = 0 is a program that matches nothing */
	__u32	n_insns;
	__u32	n_sets;
	__u64	sets;		/* user pointer to struct lindivert_set_desc[n_sets] */
	__u64	reserved;
};

#define LINDIVERT_IOC_VERSION	_IOR('s', 0x10, __u32)
#define LINDIVERT_IOC_OPEN	_IOWR('s', 0x11, struct lindivert_open_args)
#define LINDIVERT_IOC_SET_FILTER	_IOW('s', 0x12, struct lindivert_tuple)
#define LINDIVERT_IOC_START	_IO('s', 0x13)
#define LINDIVERT_IOC_STOP	_IO('s', 0x14)
#define LINDIVERT_IOC_STATS	_IOR('s', 0x15, struct lindivert_abi_stats)
#define LINDIVERT_IOC_VERDICT	_IOWR('s', 0x16, struct lindivert_verdict_args)
#define LINDIVERT_IOC_INJECT	_IOW('s', 0x17, struct lindivert_inject_args)
#define LINDIVERT_IOC_SET_PROGRAM _IOW('s', 0x18, struct lindivert_program_args)
#define LINDIVERT_IOC_SHUTDOWN	_IOW('s', 0x19, __u32)
#define LINDIVERT_IOC_GET_PARAM	_IOWR('s', 0x1a, struct lindivert_param_args)
#define LINDIVERT_IOC_SET_PARAM	_IOW('s', 0x1b, struct lindivert_param_args)

/*
 * Memory layout of the ring (mmap offset 0, read-only for user space):
 *   [ hdr_bytes: struct lindivert_ring_hdr ][ slots * slot_bytes ]
 * The consumer index lives on its own writable page (mmap offset `cons_offset`), so the kernel never has to trust a word
 * in memory that user space can write for anything but "how far has the reader got" (and clamps it).
 */
#define LINDIVERT_SLOT_HDR_BYTES 48

struct lindivert_ring_hdr {
	__u32	abi;
	__u32	slots;
	__u32	slot_bytes;
	__u32	reserved;
	__u8	pad0[48];
	__u32	prod __attribute__((aligned(64)));	/* free-running count of published slots */
	__u8	pad1[60];
};

#define LINDIVERT_SLOT_F_TRUNCATED	0x0001	/* caplen < len */
#define LINDIVERT_SLOT_F_HELD	0x0002	/* the packet is held: `id` takes a verdict */

struct lindivert_slot_hdr {
	__u64	timestamp_ns;	/* CLOCK_REALTIME at capture */
	__u64	id;		/* handle-unique, ascending; the key for LINDIVERT_IOC_VERDICT (0 when not held) */
	__u32	len;		/* IP packet length */
	__u32	caplen;		/* bytes that follow this header */
	__u32	ifindex_in;
	__u32	ifindex_out;
	__u16	flags;
	__u8	hook;		/* netfilter hook number */
	__u8	reserved0;
	__u32	reserved1;
	__u64	reserved2;
	/* caplen bytes of packet data follow, starting at the IP header */
};

struct lindivert_cons {
	__u32	cons;		/* free-running count of consumed slots; written by user space only */
};

/*
 * The layout, written down. These fail to compile when a struct or an ioctl number changes (the module and every user of this header
 * check the same values); changing one means changing the ABI, see the rules at the top.
 */
#ifdef __cplusplus
#define LINDIVERT_ABI_ASSERT(cond, what) static_assert(cond, what)
#else
#define LINDIVERT_ABI_ASSERT(cond, what) _Static_assert(cond, what)
#endif
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_tuple) == 16, "lindivert_tuple");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_open_args) == 48, "lindivert_open_args");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_abi_stats) == 232, "lindivert_abi_stats");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_verdict) == 32, "lindivert_verdict");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_verdict_args) == 16, "lindivert_verdict_args");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_inject_args) == 24, "lindivert_inject_args");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_insn) == 16, "lindivert_insn");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_set_desc) == 16, "lindivert_set_desc");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_program_args) == 32, "lindivert_program_args");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_param_args) == 16, "lindivert_param_args");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_ring_hdr) == 128 && __builtin_offsetof(struct lindivert_ring_hdr, prod) == 64, "lindivert_ring_hdr");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_slot_hdr) == 48, "lindivert_slot_hdr");
LINDIVERT_ABI_ASSERT(sizeof(struct lindivert_cons) == 4, "lindivert_cons");
LINDIVERT_ABI_ASSERT(LINDIVERT_IOC_VERSION == 0x80047310u && LINDIVERT_IOC_OPEN == 0xc0307311u && LINDIVERT_IOC_SET_FILTER == 0x40107312u &&
		 LINDIVERT_IOC_START == 0x7313u && LINDIVERT_IOC_STOP == 0x7314u && LINDIVERT_IOC_STATS == 0x80e87315u &&
		 LINDIVERT_IOC_VERDICT == 0xc0107316u && LINDIVERT_IOC_INJECT == 0x40187317u && LINDIVERT_IOC_SET_PROGRAM == 0x40207318u &&
		 LINDIVERT_IOC_SHUTDOWN == 0x40047319u && LINDIVERT_IOC_GET_PARAM == 0xc010731au &&
		 LINDIVERT_IOC_SET_PARAM == 0x4010731bu,
		 "ioctl numbers");

#endif
