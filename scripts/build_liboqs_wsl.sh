#!/usr/bin/env bash
# Reproducible native liboqs build for the four-way experiment, inside WSL
# (Ubuntu). User-local: no sudo, no global changes. Produces a 64-bit shared
# liboqs loadable by liboqs-python via ctypes.
#
#   wsl -d Ubuntu-26.04 -- bash scripts/build_liboqs_wsl.sh
#
# Pins the liboqs source to the tag matching the installed liboqs-python, builds
# a portable Release shared library with Ninja + the system gcc, and installs to
# $HOME/liboqs-install. Records compiler / build settings to that prefix.
set -euo pipefail

LIBOQS_TAG="${LIBOQS_TAG:-0.16.0}"
PREFIX="${LIBOQS_PREFIX:-$HOME/liboqs-install}"
SRC="${LIBOQS_SRC:-$HOME/build/liboqs}"

echo "toolchain: gcc=$(gcc -dumpversion) cmake=$(cmake --version | head -1) ninja=$(ninja --version)"
mkdir -p "$(dirname "$SRC")"
if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch "$LIBOQS_TAG" https://github.com/open-quantum-safe/liboqs "$SRC" \
    || git clone --depth 1 https://github.com/open-quantum-safe/liboqs "$SRC"
fi
cd "$SRC"
echo "liboqs source: $(git -C "$SRC" describe --tags --always 2>/dev/null || echo unknown)"

cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=ON \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" 2>&1 | tail -12
cmake --build build --parallel 2>&1 | tail -6
cmake --install build 2>&1 | tail -4

{
  echo "liboqs_tag=$LIBOQS_TAG"
  echo "git_describe=$(git -C "$SRC" describe --tags --always 2>/dev/null)"
  echo "compiler=$(gcc --version | head -1)"
  echo "cmake=$(cmake --version | head -1)"
  echo "build_type=Release dist_build=ON shared=ON"
  echo "prefix=$PREFIX"
} > "$PREFIX/BUILD_INFO.txt"

echo "=== installed ==="
ls -la "$PREFIX"/lib/*oqs* 2>/dev/null || ls -la "$PREFIX"/lib64/*oqs* 2>/dev/null
echo "=== arch check ==="
file "$PREFIX"/lib/liboqs.so* 2>/dev/null | head -1 || file "$PREFIX"/lib64/liboqs.so* 2>/dev/null | head -1
echo "DONE prefix=$PREFIX"
