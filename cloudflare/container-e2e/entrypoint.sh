#!/usr/bin/env sh
set -eu

# Ensure non-root FUSE works via setuid fusermount3 + /dev/fuse rw-rw-rw-
if [ -e /dev/fuse ]; then
  chmod 0666 /dev/fuse
fi

# Ensure LayerFS state/cache/mount root lives on ext4 (/workspace), owned by agent (0700)
mkdir -p /workspace/.layerfs /workspace/mnt
chmod 0700 /workspace/.layerfs
chmod 0755 /workspace/mnt
chown -R agent:agent /workspace/.layerfs /workspace/mnt

exec /container-server/sandbox "$@"
