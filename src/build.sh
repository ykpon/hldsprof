#!/bin/sh
set -eu
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 /path/to/amxmodx/scripting /path/to/build-output" >&2
    exit 2
fi
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
scripting=$(CDPATH= cd -- "$1" && pwd)
mkdir -p -- "$2"
output=$(CDPATH= cd -- "$2" && pwd)
cc=${CC:-gcc}

if [ "${HLDS_CENTOS7_RUNTIME_ONLY:-0}" = 1 ]; then
    # CentOS 7 can have 32-bit glibc runtime and GCC multilib, but only
    # x86_64 glibc development files. The calls used here exist in runtime.
    mkdir -p "$output/compat/gnu"
    : > "$output/compat/gnu/stubs-32.h"
    "$cc" -m32 -std=gnu99 -Wall -Wextra -Werror -O2 -fPIC -fvisibility=hidden \
        -I"$output/compat" -shared -nostdlib -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
        -o "$output/dsprof_amxx_i386.so" "$source_dir/dsprof.c" \
        /lib/libpthread.so.0 /lib/libc.so.6 /lib/librt.so.1 /lib/libdl.so.2 -lgcc
    "$cc" -m32 -std=gnu99 -Wall -Wextra -Werror -O2 -fPIC -fvisibility=hidden \
        -I"$output/compat" -shared -nostdlib -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-Bsymbolic \
        -o "$output/dsprof_mm_i386.so" "$source_dir/metamod.c" /lib/libc.so.6 /lib/libdl.so.2 -lgcc
else
    "$cc" -m32 -std=gnu99 -Wall -Wextra -Werror -O2 -fPIC -fvisibility=hidden \
        -shared -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack \
        -o "$output/dsprof_amxx_i386.so" "$source_dir/dsprof.c" -lrt -ldl -pthread
    "$cc" -m32 -std=gnu99 -Wall -Wextra -Werror -O2 -fPIC -fvisibility=hidden \
        -shared -Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-Bsymbolic \
        -o "$output/dsprof_mm_i386.so" "$source_dir/metamod.c" -ldl
fi

cd "$scripting"
LD_LIBRARY_PATH="$scripting${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    ./amxxpc "$source_dir/dsprof.sma" "-i$scripting/include" "-o$output/dsprof.amxx"
