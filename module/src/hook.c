// SPDX-License-Identifier: GPL-2.0-only
/* The netfilter side: a FORWARD hook that matches one 5-tuple and copies matching packets to the ring (sniff only). */
#include <linux/ip.h>
#include <linux/moduleparam.h>
#include <linux/netfilter_ipv4.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/version.h>
#include <net/ip.h>
#include <net/net_namespace.h>

#include "lindivert.h"

static unsigned int lindivert_hook_bh(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	struct lindivert_handle *handle = priv;
	struct lindivert_cpu_stats *stats = this_cpu_ptr(handle->stats);
	const struct lindivert_handle *injector = this_cpu_read(lindivert_injector);
	bool truncated = false;

	/* A packet this handle resumed is not held again at its next hook */
	if (READ_ONCE(handle->release_bit) & skb->mark)
		return NF_ACCEPT;

	/* A packet this handle (or one served before it) injects is not offered to it again: that would loop */
	if (injector && handle->nf_priority <= injector->nf_priority)
		return NF_ACCEPT;

	if (READ_ONCE(handle->recv_shutdown))
		return NF_ACCEPT;

	stats->seen++;
	if (!lindivert_prog_match(handle, skb, state))
		return NF_ACCEPT;
	stats->matched++;

	if (handle->hold_mode && !READ_ONCE(handle->send_shutdown))
		return lindivert_hold_packet(handle, skb, state);

	if (lindivert_ring_push(&handle->ring, skb, state, &truncated, 0, NULL)) {
		stats->dropped_full++;
		return NF_ACCEPT;
	}
	stats->copied++;
	if (truncated)
		stats->truncated++;
	lindivert_notify(handle);
	return NF_ACCEPT;
}

/*
 * LOCAL_OUT hooks run in the sender's process context, where the task can be preempted or migrated and a softirq can run the same hook
 * on this CPU. The hook updates per-CPU counters without atomics, so it runs with bottom halves off, as it does in softirq context.
 */
unsigned int lindivert_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	unsigned int verdict;

	local_bh_disable();
	verdict = lindivert_hook_bh(priv, skb, state);
	local_bh_enable();
	return verdict;
}

/*
 * Waking the reader for every packet costs a context switch and a poll() each, and the reader then drains one packet. Instead the
 * reader is woken when `wake_batch` packets are waiting, or `wake_us` microseconds after the first of them, whichever comes first.
 * wake_us = 0 restores the wake-up per packet (for comparison). A packet can therefore wait up to wake_us before a sleeping reader
 * sees it; a reader that is busy draining never sleeps and is not delayed at all.
 */
static unsigned int wake_batch = 32;
module_param(wake_batch, uint, 0644);
MODULE_PARM_DESC(wake_batch, "wake the reader after this many published packets (default 32)");
static unsigned int wake_us = 50;
module_param(wake_us, uint, 0644);
MODULE_PARM_DESC(wake_us, "sniffing handles: wake the reader at most this many microseconds after the first unannounced packet; 0 = wake per packet (default 50)");
/*
 * A held packet is waiting for a verdict, so batching its wake-up adds to its delay one for one. Measured in the lagsw backend benchmark.
 * waking per packet costs the reader little more CPU than batching and a fraction of NFQUEUE's, so held handles do not batch by default.
 */
static unsigned int hold_wake_us;
module_param(hold_wake_us, uint, 0644);
MODULE_PARM_DESC(hold_wake_us, "holding handles: the same as wake_us (default 0: wake per packet, the lowest added latency)");

static void lindivert_wake(struct lindivert_handle *handle)
{
	struct lindivert_cpu_stats *stats = this_cpu_ptr(handle->stats);

	atomic_set(&handle->unwoken, 0);
	stats->wakeups++;
	wake_up_interruptible(&handle->wq);
}

static enum hrtimer_restart lindivert_wake_timer_fn(struct hrtimer *timer)
{
	struct lindivert_handle *handle = container_of(timer, struct lindivert_handle, wake_timer);

	/* Clear first: a packet published from here on must be able to arm the timer again */
	atomic_set(&handle->wake_armed, 0);
	lindivert_wake(handle);
	return HRTIMER_NORESTART;
}

void lindivert_wake_timer_init(struct lindivert_handle *handle)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	hrtimer_setup(&handle->wake_timer, lindivert_wake_timer_fn, CLOCK_MONOTONIC, HRTIMER_MODE_REL_SOFT);
#else
	hrtimer_init(&handle->wake_timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL_SOFT);
	handle->wake_timer.function = lindivert_wake_timer_fn;
#endif
	atomic_set(&handle->wake_armed, 0);
	atomic_set(&handle->unwoken, 0);
}

void lindivert_wake_timer_cancel(struct lindivert_handle *handle)
{
	hrtimer_cancel(&handle->wake_timer);
}

void lindivert_notify(struct lindivert_handle *handle)
{
	const bool holding = handle->hold_mode && !READ_ONCE(handle->send_shutdown);
	const unsigned int delay_us = holding ? READ_ONCE(hold_wake_us) : READ_ONCE(wake_us);
	const unsigned int batch = READ_ONCE(wake_batch);

	/* A reader that is not asleep finds the packet by itself; wq_has_sleeper() is the barrier that pairs with poll_wait() */
	if (!wq_has_sleeper(&handle->wq))
		return;

	if (!delay_us || atomic_inc_return(&handle->unwoken) >= max(batch, 1U)) {
		lindivert_wake(handle);
		return;
	}
	/* Arm once: restarting a running timer on every packet would postpone the wake-up for as long as packets keep coming */
	if (atomic_cmpxchg(&handle->wake_armed, 0, 1) == 0)
		hrtimer_start(&handle->wake_timer, ns_to_ktime((u64)delay_us * NSEC_PER_USEC), HRTIMER_MODE_REL_SOFT);
}

int lindivert_hook_start(struct lindivert_handle *handle)
{
	static const struct {
		u32 layer;
		u8 hooknum;
	} layers[] = {
		{ LINDIVERT_OPEN_LOCAL_IN, NF_INET_LOCAL_IN },
		{ LINDIVERT_OPEN_FORWARD, NF_INET_FORWARD },
		{ LINDIVERT_OPEN_LOCAL_OUT, NF_INET_LOCAL_OUT },
	};
	unsigned int i, n = 0;
	int ret;

	for (i = 0; i < ARRAY_SIZE(layers); i++) {
		if (!(handle->layers & layers[i].layer))
			continue;
		handle->ops[n] = (struct nf_hook_ops){
			.hook = lindivert_hook,
			.pf = NFPROTO_IPV4,
			.hooknum = layers[i].hooknum,
			.priority = handle->nf_priority,
			.priv = handle,
		};
		n++;
	}
	/* Only a handle that can see one packet at two hooks needs the guard */
	WRITE_ONCE(handle->release_bit, handle->hold_mode && n > 1 ? lindivert_release_bit_get() : 0);
	ret = nf_register_net_hooks(handle->net, handle->ops, n);
	if (ret) {
		lindivert_release_bit_put(handle->release_bit);
		WRITE_ONCE(handle->release_bit, 0);
		return ret;
	}
	handle->n_ops = n;
	return 0;
}

void lindivert_hook_stop(struct lindivert_handle *handle)
{
	nf_unregister_net_hooks(handle->net, handle->ops, handle->n_ops);
	/*
	 * nf_unregister_net_hooks() does not wait for callbacks that are running: it replaces the hook array and frees the old one
	 * after a grace period. A packet can still be inside lindivert_hook(), adding a held entry or writing the ring, until the readers
	 * of the old array are done. Everything after this (the final flush, freeing the ring and the handle) relies on that.
	 */
	synchronize_net();
	handle->n_ops = 0;
	if (handle->release_bit) {
		lindivert_release_bit_put(handle->release_bit);
		WRITE_ONCE(handle->release_bit, 0);
	}
}
