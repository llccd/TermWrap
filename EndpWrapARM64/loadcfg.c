#include <windows.h>

// Native (ARM64) version of the load config struct for ARM64X images.
// The EC version comes from arm64rt.lib; the linker (LNK4294) also wants
// the native one, which libcmt normally supplies. Remaining fields zero.
IMAGE_LOAD_CONFIG_DIRECTORY64 _load_config_used = {
    sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)
};