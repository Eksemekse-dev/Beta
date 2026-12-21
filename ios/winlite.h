#include <stdint.h>

typedef struct {
    void *ctx;
    void (*log)(void *ctx, const char *line);
    void (*update)(void *ctx, const char *dialog);
    const char *(*wait_event)(void *ctx, const char *dialog);
    uint32_t (*message_box)(void *ctx, const char *text, const char *caption, uint32_t flags);
} WinliteCallbacks;

int32_t winlite_jit_available(void);
int32_t winlite_run(const char *exe, const char *drive, int32_t use_jit, const WinliteCallbacks *cb);
