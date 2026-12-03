#ifndef LINDIVERT_LIBRARY_INTERNAL_H_
#define LINDIVERT_LIBRARY_INTERNAL_H_

#include "lindivert.h"

#include "../../module/include/lindivert_abi.h"

struct lindivert_program_set {
	uint32_t kind;
	uint32_t count;
	const uint32_t* elements;
};

struct lindivert_program {
	const struct lindivert_insn* instructions;
	uint32_t instruction_count;
	const struct lindivert_program_set* sets;
	uint32_t set_count;
	uint32_t layers;
};

struct lindivert_open_config {
	uint32_t slots;
	uint32_t slot_bytes;
	int32_t priority;
	uint32_t hold_ms;
	uint32_t max_held;
	int sniff;
	int blocking_receive;
};

#ifdef __cplusplus
extern "C" {
#endif

int lindivert_open_program(const struct lindivert_open_config* config,
						   const struct lindivert_program* program,
						   struct lindivert_handle** handle);

#ifdef __cplusplus
}
#endif

#endif
