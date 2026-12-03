#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../../module/include/lindivert_ring.h"

struct lindivert_handle {
	int fd;
	void* data;
	size_t data_bytes;
	void* consumer;
	size_t consumer_bytes;
	struct lindivert_ring_view ring;
	uint32_t hooks;
	uint32_t shutdown;
	int started;
	int blocking_receive;
};

static void release_handle(struct lindivert_handle* handle)
{
	const int saved_errno = errno;
	if (handle->started)
		(void)ioctl(handle->fd, LINDIVERT_IOC_STOP);
	if (handle->data != NULL)
		(void)munmap(handle->data, handle->data_bytes);
	if (handle->consumer != NULL)
		(void)munmap(handle->consumer, handle->consumer_bytes);
	if (handle->fd >= 0)
		(void)close(handle->fd);
	free(handle);
	errno = saved_errno;
}

int lindivert_open_program(const struct lindivert_open_config* config,
						   const struct lindivert_program* program,
						   struct lindivert_handle** result)
{
	struct lindivert_handle* handle = NULL;
	struct lindivert_open_args open_args = {0};
	struct lindivert_program_args program_args = {0};
	struct lindivert_set_desc* set_descs = NULL;
	long page_size;
	uint32_t abi_version;
	int saved_errno;

	if (result == NULL) {
		errno = EINVAL;
		return -1;
	}
	*result = NULL;
	if (config == NULL || program == NULL ||
		(program->instruction_count != 0 && program->instructions == NULL) ||
		(program->set_count != 0 && program->sets == NULL)) {
		errno = EINVAL;
		return -1;
	}
	handle = calloc(1, sizeof(*handle));
	if (handle == NULL)
		return -1;
	handle->fd = -1;

	handle->fd = open("/dev/" LINDIVERT_DEVICE_NAME, O_RDWR | O_CLOEXEC);
	if (handle->fd < 0)
		goto fail;
	if (lindivert_get_abi_version(handle->fd, &abi_version) < 0)
		goto fail;
	if (abi_version != LINDIVERT_ABI_VERSION) {
		errno = EPROTONOSUPPORT;
		goto fail;
	}

	open_args.slots = config->slots;
	open_args.slot_bytes = config->slot_bytes;
	open_args.flags = program->layers | (config->sniff ? 0 : LINDIVERT_OPEN_HOLD);
	open_args.priority = config->priority;
	open_args.hold_ms = config->hold_ms;
	open_args.max_held = config->max_held;
	if (ioctl(handle->fd, LINDIVERT_IOC_OPEN, &open_args) < 0)
		goto fail;

	if (open_args.data_bytes > SIZE_MAX) {
		errno = EOVERFLOW;
		goto fail;
	}
	handle->data_bytes = (size_t)open_args.data_bytes;
	handle->data = mmap(NULL, handle->data_bytes, PROT_READ, MAP_SHARED, handle->fd, 0);
	if (handle->data == MAP_FAILED) {
		handle->data = NULL;
		goto fail;
	}
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		errno = EINVAL;
		goto fail;
	}
	handle->consumer_bytes = (size_t)page_size;
	handle->consumer = mmap(NULL,
							handle->consumer_bytes,
							PROT_READ | PROT_WRITE,
							MAP_SHARED,
							handle->fd,
							(off_t)open_args.cons_offset);
	if (handle->consumer == MAP_FAILED) {
		handle->consumer = NULL;
		goto fail;
	}
	lindivert_ring_view_init(&handle->ring,
						 handle->data,
						 open_args.hdr_bytes,
						 (struct lindivert_cons*)handle->consumer);

	if (program->set_count != 0) {
		set_descs = calloc(program->set_count, sizeof(*set_descs));
		if (set_descs == NULL)
			goto fail;
		for (uint32_t i = 0; i < program->set_count; ++i) {
			if (program->sets[i].count != 0 && program->sets[i].elements == NULL) {
				errno = EINVAL;
				goto fail;
			}
			set_descs[i].kind = program->sets[i].kind;
			set_descs[i].n = program->sets[i].count;
			set_descs[i].elems = (__u64)(uintptr_t)program->sets[i].elements;
		}
	}
	program_args.insns = (__u64)(uintptr_t)program->instructions;
	program_args.n_insns = program->instruction_count;
	program_args.n_sets = program->set_count;
	program_args.sets = (__u64)(uintptr_t)set_descs;
	if (ioctl(handle->fd, LINDIVERT_IOC_SET_PROGRAM, &program_args) < 0)
		goto fail;
	free(set_descs);
	set_descs = NULL;
	if (ioctl(handle->fd, LINDIVERT_IOC_START) < 0)
		goto fail;
	handle->started = 1;
	handle->blocking_receive = config->blocking_receive;
	if ((program->layers & LINDIVERT_OPEN_LOCAL_IN) != 0)
		handle->hooks |= LINDIVERT_HOOK_MASK_LOCAL_IN;
	if ((program->layers & LINDIVERT_OPEN_FORWARD) != 0)
		handle->hooks |= LINDIVERT_HOOK_MASK_FORWARD;
	if ((program->layers & LINDIVERT_OPEN_LOCAL_OUT) != 0)
		handle->hooks |= LINDIVERT_HOOK_MASK_LOCAL_OUT;
	*result = handle;
	return 0;

fail:
	saved_errno = errno;
	free(set_descs);
	release_handle(handle);
	errno = saved_errno;
	return -1;
}

int lindivert_fd(const struct lindivert_handle* handle)
{
	if (handle == NULL) {
		errno = EINVAL;
		return -1;
	}
	return handle->fd;
}

int lindivert_shutdown(struct lindivert_handle* handle, uint32_t how)
{
	if (handle == NULL || how == 0 || (how & ~LINDIVERT_SHUTDOWN_BOTH) != 0) {
		errno = EINVAL;
		return -1;
	}
	if (ioctl(handle->fd, LINDIVERT_IOC_SHUTDOWN, &how) < 0)
		return -1;
	__atomic_fetch_or(&handle->shutdown, how, __ATOMIC_RELEASE);
	return 0;
}

int lindivert_get_hooks(const struct lindivert_handle* handle, uint32_t* hooks)
{
	if (handle == NULL || hooks == NULL) {
		errno = EINVAL;
		return -1;
	}
	*hooks = handle->hooks;
	return 0;
}

int lindivert_receive(struct lindivert_handle* handle,
					  void* buffer,
					  size_t capacity,
					  size_t* length,
					  struct lindivert_packet* packet)
{
	const struct lindivert_slot_hdr* slot;
	const unsigned char* data;
	uint32_t caplen;

	if (length != NULL)
		*length = 0;
	if (handle == NULL || length == NULL || packet == NULL || (capacity != 0 && buffer == NULL)) {
		errno = EINVAL;
		return -1;
	}
	while (lindivert_ring_avail(&handle->ring) == 0) {
		if (__atomic_load_n(&handle->shutdown, __ATOMIC_ACQUIRE) & LINDIVERT_SHUTDOWN_RECV)
			return 0;
		if (!handle->blocking_receive) {
			errno = EAGAIN;
			return -1;
		}

		struct pollfd wait = {handle->fd, POLLIN, 0};
		if (poll(&wait, 1, -1) < 0)
			return -1;
		if (wait.revents & POLLNVAL) {
			errno = EBADF;
			return -1;
		}
		if (wait.revents & POLLERR) {
			errno = EIO;
			return -1;
		}
		if (lindivert_ring_avail(&handle->ring) != 0)
			break;
		if ((wait.revents & POLLHUP) ||
			(__atomic_load_n(&handle->shutdown, __ATOMIC_ACQUIRE) & LINDIVERT_SHUTDOWN_RECV))
			return 0;
		if ((wait.revents & POLLIN) == 0) {
			errno = EIO;
			return -1;
		}
	}
	slot = lindivert_ring_slot(&handle->ring, 0);
	caplen = lindivert_slot_caplen(&handle->ring, slot);
	packet->id = slot->id;
	packet->timestamp_ns = slot->timestamp_ns;
	packet->length = slot->len;
	packet->captured_length = caplen;
	packet->ifindex_in = slot->ifindex_in;
	packet->ifindex_out = slot->ifindex_out;
	packet->flags = slot->flags;
	packet->hook = slot->hook;
	if (caplen > capacity) {
		*length = caplen;
		lindivert_ring_release(&handle->ring, 1);
		errno = EMSGSIZE;
		return -1;
	}
	data = lindivert_slot_data(slot);
	if (caplen != 0)
		memcpy(buffer, data, caplen);
	*length = caplen;
	lindivert_ring_release(&handle->ring, 1);
	return 0;
}

void lindivert_close(struct lindivert_handle* handle)
{
	if (handle != NULL)
		release_handle(handle);
}
