#ifndef LINDIVERT_H_
#define LINDIVERT_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int lindivert_get_abi_version(int fd, uint32_t* version);

#ifdef __cplusplus
}
#endif

#endif
