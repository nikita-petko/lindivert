/* User-space consumer of the lindivert ring (see lindivert_abi.h). Header-only so tests can drive it with a fake producer. */
#ifndef LINDIVERT_RING_H_
#define LINDIVERT_RING_H_

#include "lindivert_abi.h"

struct lindivert_ring_view {
	const struct lindivert_ring_hdr* hdr;
	const unsigned char*		 slots;
	struct lindivert_cons*			 cons_page;
	__u32						 mask;
	__u32						 slot_bytes;
	__u32						 local_cons;
};

static inline void lindivert_ring_view_init(struct lindivert_ring_view* view, const void* data, __u32 hdr_bytes, struct lindivert_cons* cons_page)
{
	view->hdr		 = (const struct lindivert_ring_hdr*)data;
	view->slots		 = (const unsigned char*)data + hdr_bytes;
	view->cons_page	 = cons_page;
	view->mask		 = view->hdr->slots - 1;
	view->slot_bytes = view->hdr->slot_bytes;
	view->local_cons = __atomic_load_n(&cons_page->cons, __ATOMIC_RELAXED);
}

/* Number of slots published and not yet released. */
static inline __u32 lindivert_ring_avail(const struct lindivert_ring_view* view)
{
	return __atomic_load_n(&view->hdr->prod, __ATOMIC_ACQUIRE) - view->local_cons;
}

/* The slot `ahead` positions after the oldest unreleased one (ahead < lindivert_ring_avail()). */
static inline const struct lindivert_slot_hdr* lindivert_ring_slot(const struct lindivert_ring_view* view, __u32 ahead)
{
	return (const struct lindivert_slot_hdr*)(view->slots + (size_t)((view->local_cons + ahead) & view->mask) * view->slot_bytes);
}

static inline const unsigned char* lindivert_slot_data(const struct lindivert_slot_hdr* slot)
{
	return (const unsigned char*)slot + LINDIVERT_SLOT_HDR_BYTES;
}

/* Capture length clamped to what fits in a slot, so a corrupt header can never make the reader run off the mapping. */
static inline __u32 lindivert_slot_caplen(const struct lindivert_ring_view* view, const struct lindivert_slot_hdr* slot)
{
	const __u32 limit = view->slot_bytes - LINDIVERT_SLOT_HDR_BYTES;
	return slot->caplen < limit ? slot->caplen : limit;
}

/* Hands `count` slots back to the kernel. */
static inline void lindivert_ring_release(struct lindivert_ring_view* view, __u32 count)
{
	view->local_cons += count;
	__atomic_store_n(&view->cons_page->cons, view->local_cons, __ATOMIC_RELEASE);
}

#endif
