#include <stdio.h>

#include "lindivert_vm.h"

static int check(const char *name, int passed)
{
	printf("[%s] %s\n", passed ? " ok " : "FAIL", name);
	return passed ? 0 : 1;
}

int main(void)
{
	unsigned char packet[28] = {0};
	packet[0] = 0x45;
	packet[2] = 0;
	packet[3] = sizeof(packet);
	packet[9] = 17;
	packet[22] = 0x23;
	packet[23] = 0x28;

	struct lindivert_insn insns[2] = {0};
	insns[0].op = LINDIVERT_OP_EQ;
	insns[0].src = LINDIVERT_SRC_UDP_DPORT;
	insns[0].a = 9000;
	insns[0].fail = 2;
	insns[1].op = LINDIVERT_OP_ACCEPT;

	struct lindivert_vm_ctx ctx = {0};
	ctx.pkt = packet;
	ctx.len = sizeof(packet);
	ctx.total_len = sizeof(packet);

	int failures = 0;
	failures += check("valid bytecode verifies", lindivert_vm_verify(insns, 2, NULL, 0) == 0);
	failures += check("matching UDP port is accepted", lindivert_vm_run(insns, 2, NULL, 0, &ctx) == 1);
	packet[23] = 0x29;
	failures += check("non-matching UDP port is rejected", lindivert_vm_run(insns, 2, NULL, 0, &ctx) == 0);
	insns[0].fail = 3;
	failures += check("out-of-range jump is rejected", lindivert_vm_verify(insns, 2, NULL, 0) == LINDIVERT_VM_EINVAL);
	return failures == 0 ? 0 : 1;
}
