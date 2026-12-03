#include "filter_program.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <string>

#include "filter/filter_ast.h"

struct lindivert_compiled_filter {
	lindivertf::Program program;
	std::vector<lindivert_vm_set> sets;
	linux_shared::Node ast;
	std::string formatted;
};

namespace {
	int precedence(const linux_shared::Node& node)
	{
		switch (node.type) {
		case linux_shared::Node::Type::disjunction:
			return 1;
		case linux_shared::Node::Type::conjunction:
			return 2;
		case linux_shared::Node::Type::negation:
			return 3;
		case linux_shared::Node::Type::leaf:
			if (node.leaf.kind == linux_shared::LeafKind::addr && node.leaf.addrs.size() > 1)
				return 1;
			return 4;
		case linux_shared::Node::Type::constant:
			return 4;
		}
		return 4;
	}

	std::string format_ipv4(uint32_t address)
	{
		char buffer[16];
		std::snprintf(buffer,
					  sizeof(buffer),
					  "%u.%u.%u.%u",
					  (address >> 24) & 0xFF,
					  (address >> 16) & 0xFF,
					  (address >> 8) & 0xFF,
					  address & 0xFF);
		return buffer;
	}

	const char* format_tcp_flag(const char* flag)
	{
		if (std::strcmp(flag, "fin") == 0)
			return "Fin";
		if (std::strcmp(flag, "syn") == 0)
			return "Syn";
		if (std::strcmp(flag, "rst") == 0)
			return "Rst";
		if (std::strcmp(flag, "psh") == 0)
			return "Psh";
		if (std::strcmp(flag, "ack") == 0)
			return "Ack";
		if (std::strcmp(flag, "urg") == 0)
			return "Urg";
		return "";
	}

	std::string format_leaf(const linux_shared::Leaf& leaf)
	{
		switch (leaf.kind) {
		case linux_shared::LeafKind::proto_tcp:
			return "tcp";
		case linux_shared::LeafKind::proto_udp:
			return "udp";
		case linux_shared::LeafKind::proto_ip:
			return "ip";
		case linux_shared::LeafKind::proto_ipv6:
			return "ipv6";
		case linux_shared::LeafKind::outbound:
			return "outbound";
		case linux_shared::LeafKind::inbound:
			return "inbound";
		case linux_shared::LeafKind::flag:
			return std::string("tcp.") + format_tcp_flag(leaf.flag_name);
		case linux_shared::LeafKind::addr: {
			const char* field = leaf.side == linux_shared::Side::src ? "ip.SrcAddr" :
								leaf.side == linux_shared::Side::dst ? "ip.DstAddr" : "ip.Addr";
			std::string result;
			for (uint32_t address : leaf.addrs) {
				if (!result.empty())
					result += " or ";
				result += std::string(field) + " == " + format_ipv4(address);
			}
			return result.empty() ? "false" : result;
		}
		case linux_shared::LeafKind::port:
			return std::string(leaf.tcp_port ? "tcp." : "udp.") +
				   (leaf.side == linux_shared::Side::src ? "SrcPort" : "DstPort") + " == " + std::to_string(leaf.number);
		case linux_shared::LeafKind::if_index:
			return "ifIdx == " + std::to_string(leaf.number);
		}
		return "false";
	}

	std::string format_node(const linux_shared::Node& node, int parent_precedence = 0)
	{
		const int own_precedence = precedence(node);
		std::string text;
		switch (node.type) {
		case linux_shared::Node::Type::constant:
			text = node.value ? "true" : "false";
			break;
		case linux_shared::Node::Type::leaf:
			text = format_leaf(node.leaf);
			break;
		case linux_shared::Node::Type::negation:
			text = "!" + format_node(node.kids.front(), own_precedence);
			break;
		case linux_shared::Node::Type::conjunction:
		case linux_shared::Node::Type::disjunction: {
			const char* op = node.type == linux_shared::Node::Type::conjunction ? " and " : " or ";
			for (const linux_shared::Node& child : node.kids) {
				if (!text.empty())
					text += op;
				text += format_node(child, own_precedence);
			}
			break;
		}
		}
		if (own_precedence < parent_precedence)
			return "(" + text + ")";
		return text;
	}

	bool hook_context(uint8_t hook, uint32_t& layer, uint8_t& vm_hook)
	{
		switch (hook) {
		case LINDIVERT_HOOK_LOCAL_IN:
			layer = LINDIVERT_OPEN_LOCAL_IN;
			vm_hook = 1;
			return true;
		case LINDIVERT_HOOK_FORWARD:
			layer = LINDIVERT_OPEN_FORWARD;
			vm_hook = 2;
			return true;
		case LINDIVERT_HOOK_LOCAL_OUT:
			layer = LINDIVERT_OPEN_LOCAL_OUT;
			vm_hook = 3;
			return true;
		default:
			return false;
		}
	}
}  // namespace

extern "C" int lindivert_compile_filter(const char* filter,
										uint32_t flags,
										lindivert_compiled_filter** compiled_filter,
										struct lindivert_filter_error* filter_error)
{
	if (filter_error != nullptr)
		lindivertf::set_filter_error(filter_error, 0, "");
	if (compiled_filter == nullptr) {
		lindivertf::set_filter_error(filter_error, 0, "compiled filter output must not be null");
		errno = EINVAL;
		return -1;
	}
	*compiled_filter = nullptr;

	try {
		lindivertf::Program program;
		std::string error;
		uint32_t position = 0;
		if (!lindivertf::compile_filter(filter, flags, program, error, position)) {
			lindivertf::set_filter_error(filter_error, position, error.c_str());
			errno = EINVAL;
			return -1;
		}

		std::unique_ptr<lindivert_compiled_filter> result(new lindivert_compiled_filter);
		result->program = std::move(program);
		result->sets = lindivertf::vm_sets(result->program);
		result->ast = linux_shared::parse_filter(filter);
		result->formatted = format_node(result->ast);
		*compiled_filter = result.release();
		return 0;
	} catch (const std::bad_alloc&) {
		lindivertf::set_filter_error(filter_error, 0, "out of memory while compiling filter");
		errno = ENOMEM;
		return -1;
	}
}

extern "C" int lindivert_eval_filter(const lindivert_compiled_filter* compiled_filter,
									 const void* packet,
									 const struct lindivert_packet* metadata,
									 int* matches)
{
	const uint8_t* bytes = static_cast<const uint8_t*>(packet);
	struct lindivert_vm_ctx context = {};
	uint32_t layer;
	uint8_t hook;

	if (compiled_filter == nullptr || packet == nullptr || metadata == nullptr || matches == nullptr ||
		metadata->captured_length == 0 || metadata->captured_length > metadata->length ||
		!hook_context(metadata->hook, layer, hook)) {
		errno = EINVAL;
		return -1;
	}
	if (metadata->captured_length < 20) {
		errno = EMSGSIZE;
		return -1;
	}
	if ((bytes[0] >> 4) == 6) {
		*matches = 0;
		return 0;
	}
	if ((bytes[0] >> 4) != 4) {
		errno = EAFNOSUPPORT;
		return -1;
	}

	const uint32_t ip_header_length = static_cast<uint32_t>(bytes[0] & 0x0F) * 4;
	if (ip_header_length < 20) {
		errno = EINVAL;
		return -1;
	}
	if (ip_header_length > metadata->captured_length) {
		errno = EMSGSIZE;
		return -1;
	}
	const uint32_t ip_length = (static_cast<uint32_t>(bytes[2]) << 8) | bytes[3];
	if ((ip_length != 0 && ip_length < ip_header_length) || ip_length > metadata->length) {
		errno = EINVAL;
		return -1;
	}

	if ((compiled_filter->program.layers & layer) == 0) {
		*matches = 0;
		return 0;
	}
	context.pkt = bytes;
	context.len = std::min(metadata->captured_length, static_cast<uint32_t>(LINDIVERT_VM_PREFIX));
	context.total_len = metadata->length;
	context.in_ifindex = metadata->ifindex_in;
	context.out_ifindex = metadata->ifindex_out;
	context.outbound = metadata->hook != LINDIVERT_HOOK_LOCAL_IN;
	context.hook = hook;
	*matches = lindivert_vm_run(compiled_filter->program.insns.data(),
								static_cast<uint32_t>(compiled_filter->program.insns.size()),
								compiled_filter->sets.data(),
								static_cast<uint32_t>(compiled_filter->sets.size()),
								&context);
	return 0;
}

extern "C" int lindivert_format_filter(const lindivert_compiled_filter* compiled_filter,
									   char* buffer,
									   size_t capacity,
									   size_t* length)
{
	if (compiled_filter == nullptr || length == nullptr || (buffer == nullptr && capacity != 0)) {
		errno = EINVAL;
		return -1;
	}
	*length = compiled_filter->formatted.size();
	if (buffer == nullptr)
		return 0;
	if (capacity <= compiled_filter->formatted.size()) {
		errno = ENOSPC;
		return -1;
	}
	std::memcpy(buffer, compiled_filter->formatted.c_str(), compiled_filter->formatted.size() + 1);
	return 0;
}

extern "C" void lindivert_free_filter(lindivert_compiled_filter* compiled_filter)
{
	delete compiled_filter;
}
