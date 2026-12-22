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
    mkdir -p runtime/bin runtime/lib/python3.12
    touch runtime/bin/python3.12
    ro "$4/bin/python3.12" runtime/bin/python3.12
    if [ -f "$4/lib/libpython3.12.so.1.0" ]; then
        touch runtime/lib/libpython3.12.so.1.0
        ro "$4/lib/libpython3.12.so.1.0" runtime/lib/libpython3.12.so.1.0
    fi
    ro "$4/lib/python3.12" runtime/lib/python3.12
    python=/runtime/bin/python3.12
fi
# Do not expose the host application's installed packages to the reader.
for site in usr/lib/python3.12/site-packages runtime/lib/python3.12/site-packages; do
    if [ -d "$site" ]; then
        mount -n -t tmpfs -o ro,nosuid,nodev,noexec,size=4k tmpfs "$site"
    fi
done
mount -n -o remount,bind,ro,nosuid,nodev "$root" "$root"
exec prlimit --as=402653184 --cpu=8 --fsize=1048576 --nproc=1 --nofile=32 --core=0 \
    setpriv --no-new-privs capsh --noamb --drop=all --chroot=. --caps= --shell="$python" -- \
    -BIS -c 'import sys,runpy; sys.path.insert(0,"/packages"); runpy.run_path("/extract.py",run_name="__main__")' "$5" "$6"
