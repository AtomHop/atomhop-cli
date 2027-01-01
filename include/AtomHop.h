#ifndef ATOMHOP_CORE_H
#define ATOMHOP_CORE_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

typedef struct AHSession AHSession;
typedef struct {
    int32_t code;
    char *text;
} AHReply;

// All input pointers are borrowed until return. Strings are NUL-terminated UTF-8.
// Each reply owns its optional text. Release it once with ah_release.
const char *ah_version(void);
// Version compatibility only. Activation still verifies the signed app.
bool ah_provider_supported(const char *version);
void ah_release(AHReply reply);
AHReply ah_profile(const char *directory);
AHReply ah_import(const char *directory, const char *options, const uint8_t *data, size_t length);

// A successful start transfers one session to the host. Consume events on
// one worker until an empty success or error reports final cleanup. Select
// and stop may run concurrently. Destroy only after the last call returns.
AHReply ah_start(const char *directory, bool consent, AHSession **out);
AHReply ah_next(const AHSession *session);
AHReply ah_select(const AHSession *session, const char *node, bool warp);
void ah_stop(const AHSession *session);
void ah_destroy(AHSession *session);

// Serialize calls on one owner. Close releases the handle even on error.
// The data pointer is only required for import. No secrets in command JSON.
typedef struct AHWorkspace AHWorkspace;
AHReply ah_workspace_open(const char *directory, const char *coverage, bool updates, AHWorkspace **out);
AHReply ah_workspace_call(AHWorkspace *handle, const char *command, const uint8_t *data, size_t length);
AHReply ah_workspace_close(AHWorkspace *handle);

// Used only by an isolated invocation of this same application executable.
int32_t ah_supervise(void);
#endif
