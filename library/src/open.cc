#include "internal.h"

#include "filter_program.h"

#include <cerrno>
#include <new>
#include <string>
#include <vector>

namespace {
	constexpr uint32_t kDefaultSlots = 2048;
	constexpr uint32_t kDefaultSlotBytes = 4096;
}  // namespace

extern "C" int lindivert_validate_filter(const char* filter, uint32_t flags, struct lindivert_filter_error* filter_error)
{
	if (filter_error != nullptr)
		lindivertf::set_filter_error(filter_error, 0, "");
	try {
		lindivertf::Program program;
		std::string error;
		uint32_t position = 0;
		if (!lindivertf::compile_filter(filter, flags, program, error, position)) {
			lindivertf::set_filter_error(filter_error, position, error.c_str());
			errno = EINVAL;
			return -1;
		}
		return 0;
	} catch (const std::bad_alloc&) {
		lindivertf::set_filter_error(filter_error, 0, "out of memory while compiling filter");
		errno = ENOMEM;
		return -1;
	}
}

extern "C" struct lindivert_handle* lindivert_open(const char* filter,
												   const struct lindivert_open_options* options,
												   struct lindivert_filter_error* filter_error)
{
	if (filter_error != nullptr)
		lindivertf::set_filter_error(filter_error, 0, "");
	if (options == nullptr) {
		lindivertf::set_filter_error(filter_error, 0, "open options must not be null");
		errno = EINVAL;
		return nullptr;
	}
	try {
		lindivertf::Program program;
		std::string error;
		uint32_t position = 0;
		if (!lindivertf::compile_filter(filter, options->flags, program, error, position)) {
			lindivertf::set_filter_error(filter_error, position, error.c_str());
			errno = EINVAL;
			return nullptr;
		}

		std::vector<struct lindivert_program_set> sets;
		sets.reserve(program.sets.size());
		for (const lindivertf::SetData& set : program.sets) {
			const uint32_t per_element = set.kind == LINDIVERT_SET_PORTS ? 2 : 1;
			sets.push_back({set.kind, static_cast<uint32_t>(set.elems.size() / per_element), set.elems.data()});
		}
		const struct lindivert_program compiled = {
			program.insns.data(),
			static_cast<uint32_t>(program.insns.size()),
			sets.data(),
			static_cast<uint32_t>(sets.size()),
			program.layers,
		};
		const struct lindivert_open_config config = {
			options->slots == 0 ? kDefaultSlots : options->slots,
			options->slot_bytes == 0 ? kDefaultSlotBytes : options->slot_bytes,
			options->priority,
			options->hold_ms,
			options->max_held,
			(options->flags & LINDIVERT_FLAG_SNIFF) != 0,
			(options->flags & LINDIVERT_FLAG_RECV_BLOCK) != 0,
		};
		struct lindivert_handle* handle = nullptr;
		if (lindivert_open_program(&config, &compiled, &handle) < 0)
			return nullptr;
		return handle;
	} catch (const std::bad_alloc&) {
		lindivertf::set_filter_error(filter_error, 0, "out of memory while compiling filter");
		errno = ENOMEM;
		return nullptr;
	}
}
