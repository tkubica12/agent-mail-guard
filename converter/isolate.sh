#!/bin/sh
# Run only inside the private mount, PID, user, IPC and network namespaces.
set -eu
root=$1
mount -n -t tmpfs -o size=1m,nosuid,nodev tmpfs "$root"
cd "$root"
mkdir -p usr/bin usr/lib/x86_64-linux-gnu lib64 runtime packages dev
touch dev/urandom
mount -n --bind /dev/urandom dev/urandom
mount -n -o remount,bind,ro,nosuid,noexec dev/urandom
ln -s usr/lib lib
ro() {
    mount -n --bind "$1" "$2"
    mount -n -o remount,bind,ro,nosuid,nodev "$2"
}
ro /usr/lib/x86_64-linux-gnu usr/lib/x86_64-linux-gnu
ro /usr/lib64 lib64
touch extract.py
ro "$2/extract.py" extract.py
ro "$3" packages
if [ "$4" = /usr ]; then
    mkdir usr/lib/python3.12
    ro /usr/lib/python3.12 usr/lib/python3.12
    touch usr/bin/python3.12
    ro /usr/bin/python3.12 usr/bin/python3.12
    python=/usr/bin/python3.12
else
    ro "$4" runtime
    python=/runtime/bin/python3.12
fi
mount -n -o remount,bind,ro,nosuid,nodev "$root" "$root"
exec prlimit --as=402653184 --cpu=8 --fsize=1048576 --nproc=1 --nofile=32 --core=0 \
    setpriv --no-new-privs capsh --noamb --drop=all --chroot=. --caps= --shell="$python" -- \
    -BIS -c 'import sys,runpy; sys.path.insert(0,"/packages"); runpy.run_path("/extract.py",run_name="__main__")' "$5" "$6"
