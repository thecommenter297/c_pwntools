#!/usr/bin/env bash
set -euo pipefail

# Thay OWNER/REPO bằng repository thật trước khi publish.
REPO="${PWNGCC_REPO:-thecommenter297/c_pwntools}"
REF="${PWNGCC_REF:-main}"

BASE_URL="${PWNGCC_BASE_URL:-https://raw.githubusercontent.com/${REPO}/${REF}}"

if [[ "$BASE_URL" == *'OWNER/REPO'* ]]; then
    echo '[!] Configure GitHub repository first.' >&2
    exit 2
fi

for required in curl install mktemp; do
    command -v "$required" >/dev/null 2>&1 || {
        echo "[!] Missing: $required" >&2
        exit 1
    }
done

command -v g++ >/dev/null 2>&1 || {
    echo '[!] Missing g++. Install: sudo apt install g++' >&2
    exit 1
}

: "${HOME:?HOME must be set}"

bin_dir="$HOME/.local/bin"
include_dir="${XDG_DATA_HOME:-$HOME/.local/share}/pwngcc"
tmp_dir="$(mktemp -d)"

trap 'rm -rf -- "$tmp_dir"' EXIT

echo '[*] Downloading pwngcc...'

curl -fsSL --retry 2 \
    "$BASE_URL/pwntools.h" \
    -o "$tmp_dir/pwntools.h"

curl -fsSL --retry 2 \
    "$BASE_URL/pwngcc" \
    -o "$tmp_dir/pwngcc"

# Validate downloaded files.
[[ -s "$tmp_dir/pwntools.h" ]] || {
    echo '[!] Empty header file.' >&2
    exit 1
}

bash -n "$tmp_dir/pwngcc"

# Install to user directories.
mkdir -p -- "$bin_dir" "$include_dir"

install -m 644 \
    "$tmp_dir/pwntools.h" \
    "$include_dir/pwntools.h"

install -m 755 \
    "$tmp_dir/pwngcc" \
    "$bin_dir/pwngcc"

echo "[+] Installed: $bin_dir/pwngcc"
echo "[+] Header: $include_dir/pwntools.h"

# Configure PATH for Bash when needed.
if [[ ":$PATH:" != *":$bin_dir:"* ]]; then
    if [[ -f "$HOME/.bashrc" ]] &&
       ! grep -Fq '# pwngcc: user-level bin' "$HOME/.bashrc"; then

        printf '\n# pwngcc: user-level bin\nexport PATH="$HOME/.local/bin:$PATH"\n' \
            >> "$HOME/.bashrc"

        echo '[*] Updated ~/.bashrc.'
    fi

    echo '[*] To use in this terminal:'
    echo '    export PATH="$HOME/.local/bin:$PATH"'
fi

echo '[+] Installation complete.'
echo '[+] Usage: pwngcc exploit.c'
