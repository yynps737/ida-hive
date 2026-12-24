#ifndef IH_COMMANDS_H
#define IH_COMMANDS_H

#include "ih_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

const ih_cmd_entry_t *ih_get_commands(size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* IH_COMMANDS_H */
