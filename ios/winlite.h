#include <stdint.h>
#include <stddef.h>

typedef struct {
    void *ctx;
    void (*log)(void *ctx, const char *line);
    void (*update)(void *ctx, const char *dialog);
    const char *(*wait_event)(void *ctx, const char *dialog);
    uint32_t (*message_box)(void *ctx, const char *text, const char *caption, uint32_t flags);
} WinliteCallbacks;

int32_t winlite_jit_available(void);
int32_t winlite_run(const char *exe, const char *drive, int32_t use_jit, const WinliteCallbacks *cb);
int32_t winlite_run_args(const char *exe, const char *drive, const char *args, int32_t use_jit, const WinliteCallbacks *cb);
int32_t winlite_run_with_arch(const char *exe, const char *drive, const char *args, const char *arch, int32_t use_jit, const WinliteCallbacks *cb);
size_t winlite_framebuffer(uint32_t *w_out, uint32_t *h_out, uint8_t *out, size_t cap);
