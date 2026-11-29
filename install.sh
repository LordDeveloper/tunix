#!/bin/sh
set -eu

case "$(uname -s):$(uname -m)" in
  Linux:x86_64) asset=tunix-linux-amd64 ;;
  Linux:aarch64|Linux:arm64) asset=tunix-linux-arm64 ;;
  *) printf '%s\n' 'tunix installer supports Linux amd64 and arm64' >&2; exit 1 ;;
esac

if [ -n "${TUNIX_INSTALL_DIR:-}" ]; then
  dir=$TUNIX_INSTALL_DIR
else
  if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'Run the system installer as root (for example, pipe it into sudo sh).' >&2
    exit 1
  fi
  dir=/usr/local/bin
  install -d -m 0700 /etc/tunix /etc/tunix/tunnels
fi
mkdir -p -- "$dir"
stage=$(mktemp -d -- "$dir/.tunix-install.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

if [ "$#" -gt 1 ]; then
  printf '%s\n' 'usage: install.sh [RELEASE_DIRECTORY]' >&2
  exit 1
fi
if [ "$#" -eq 1 ]; then
  tag="local release"
  for file in SHA256SUMS "$asset"; do
    cp -- "$1/$file" "$stage/$file"
  done
else
  repo=https://github.com/LordDeveloper/tunix
  url=$(curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 \
    -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest")
  tag=${url#"$repo/releases/tag/"}
  if ! printf '%s\n' "$tag" | LC_ALL=C grep -Eq '^(build-[a-f0-9]{40}|v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$'; then
    printf '%s\n' 'Unable to identify the latest tunix Linux release' >&2
    exit 1
  fi
  for file in SHA256SUMS "$asset"; do
    curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 \
      -fsSL -o "$stage/$file" "$repo/releases/download/$tag/$file"
  done
fi
awk -v asset="$asset" '$2 == asset { print $1 "  " asset; found++ } END { if (found != 1) exit 1 }' \
  "$stage/SHA256SUMS" > "$stage/checksum"
(cd "$stage" && sha256sum --strict --check checksum)
chmod 0755 "$stage/$asset"
mv -fT -- "$stage/$asset" "$dir/tunix"
printf 'Installed %s at %s/tunix\n' "$tag" "$dir"
