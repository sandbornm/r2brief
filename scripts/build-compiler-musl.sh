#!/bin/sh
set -eu

archive=$1
debian_patches=$2
printf '%s  %s\n' \
    d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a "$archive" \
    a01d837ef541178dbe58d30806d3995eaabdd9a02e5d06cf5873ab5b0c9c4159 "$debian_patches" |
    sha256sum --check

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar -xzf "$archive" -C "$work"
tar -xJf "$debian_patches" -C "$work" debian/patches
source="$work/musl-1.2.6"
patches="$work/debian/patches"
while read -r patch_file options; do
    case "$patch_file" in ''|\#*) continue ;; esac
    case "$options" in
        ''|-p1|\#*) ;;
        *) printf 'Unsupported patch options for %s\n' "$patch_file" >&2; exit 1 ;;
    esac
    patch --batch --forward --fuzz=0 -d "$source" -p1 -i "$patches/$patch_file"
done < "$patches/series"

cat > "$work/smoke.c" <<'EOF'
#include <stdio.h>
int main(void) {
    return puts("compiler smoke") < 0;
}
EOF

build_runtime() {
    toolchain=$1
    target=$2
    machine=$3
    prefix="/musl/$target"
    mkdir "$work/$target"
    (
        cd "$work/$target"
        CC="$toolchain-gcc" "$source/configure" --target="$toolchain" \
            --prefix="$prefix" --disable-shared --enable-wrapper=gcc
        make -s -j2
        make -s install
    )

    for file in include/stdio.h lib/crt1.o lib/Scrt1.o lib/crti.o lib/crtn.o lib/libc.a lib/musl-gcc.specs; do
        if [ ! -s "$prefix/$file" ]; then
            printf 'Missing musl runtime file: %s\n' "$prefix/$file" >&2
            return 1
        fi
    done
    ln -s "$prefix/lib/musl-gcc.specs" "/musl/$target.specs"
    "$toolchain-gcc" -static "-specs=/musl/$target.specs" "$work/smoke.c" -o "$work/$target.elf"
    readelf -h -l "$work/$target.elf" > "$work/$target.headers"
    if ! grep -Eq "Machine:[[:space:]]+$machine$" "$work/$target.headers"; then
        printf 'Musl smoke binary has the wrong ELF architecture: %s (expected %s)\n' "$target" "$machine" >&2
        return 1
    fi
    if grep -q INTERP "$work/$target.headers"; then
        printf 'Musl smoke binary requested a dynamic loader: %s\n' "$target" >&2
        return 1
    fi
    printf 'Linked a static musl libc sample for %s\n' "$target"
}

mkdir -p /musl
build_runtime aarch64-linux-gnu aarch64-linux-musl AArch64
build_runtime arm-linux-gnueabihf arm-linux-musleabihf ARM
