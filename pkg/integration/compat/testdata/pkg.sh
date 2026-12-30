# What the package tools say when they build a package, and install it, query it and remove it in a root of their own (as they are used to make an image): dpkg-deb builds a package of a few files, a link and a directory with a mode, dpkg --root installs it, and the database it keeps says what is in it.  Each line is the label of a command, its status and what it printed.
mkdir -p "$1" && cd "$1" || exit 2
umask 022
root=$(pwd -P)
export LC_ALL=C
e() {
	label=$1
	shift
	# what a command prints and what it says of itself are kept apart: dpkg runs the hooks that its host has (needrestart's, on a runner), whose messages and dpkg's own are written to one pipe by different processes, and where each piece falls in it is the order they were scheduled in, which is why what it says of itself is sorted by line, and what needrestart's hook says of its own directory under /run, which a user may not make and which is the host's and no part of what the package tools do, is left out
	"$@" > .out 2> .err
	rc=$?
	printf '%s: rc=%s out=%s err=%s\n' "$label" "$rc" "$(tr '\n' '|' < .out | sed "s|$root|ROOT|g")" "$(sort < .err | grep -v -e "^mkdir: Permission denied\$" -e "^touch: cannot touch .*/run/needrestart/" | tr '\n' '|' | sed "s|$root|ROOT|g")"
	rm -f .out .err
}

mkdir -p pkg/DEBIAN pkg/usr/bin pkg/usr/share/doc/demo pkg/etc/demo
cat > pkg/DEBIAN/control <<'C'
Package: demo
Version: 1.0
Architecture: all
Maintainer: a <a@example.com>
Description: a demo package
 with a long description.
C
printf '#!/bin/sh\necho demo\n' > pkg/usr/bin/demo
chmod 755 pkg/usr/bin/demo
printf 'doc\n' > pkg/usr/share/doc/demo/README
printf 'setting=1\n' > pkg/etc/demo/demo.conf
printf '/etc/demo/demo.conf\n' > pkg/DEBIAN/conffiles
ln -s demo pkg/usr/bin/demo-link
chmod 750 pkg/etc/demo
printf '#!/bin/sh\necho postinst ran >> "$DPKG_ROOT/postinst.log"\n' > pkg/DEBIAN/postinst
chmod 755 pkg/DEBIAN/postinst
e dpkg-deb dpkg-deb --root-owner-group -Zgzip -b pkg demo.deb
e dpkg-deb-contents sh -c 'dpkg-deb -c demo.deb | sed "s/^\([-dl][rwxs-]*\) [^ ]* *\([0-9]*\) [0-9-]* [0-9:]* /\1 \2 /" | sort | tr -s " "'
e dpkg-deb-field dpkg-deb -f demo.deb Package Version
e root-setup sh -c 'mkdir -p inst/var/lib/dpkg inst/etc inst/usr && : > inst/var/lib/dpkg/status && : > inst/var/lib/dpkg/available'
e dpkg-install sh -c 'dpkg --force-not-root --force-bad-path --force-script-chrootless --root=inst --log=inst/dpkg.log -i demo.deb | grep -v "^(Reading database" | sed "s|$PWD|ROOT|g"'
e installed-files sh -c 'cd inst && find usr etc -type f -o -type l | sort | tr "\n" " "'
e installed-modes sh -c 'cd inst && stat -c "%n %a" usr/bin/demo etc/demo etc/demo/demo.conf | tr "\n" ","'
e installed-link sh -c 'readlink inst/usr/bin/demo-link'
e status dpkg --root=inst --force-not-root -s demo
e list sh -c 'dpkg --root=inst --force-not-root -L demo | sort | tr "\n" " "'
e postinst-ran sh -c 'cat inst/postinst.log 2>&1'
e search sh -c 'dpkg --root=inst --force-not-root -S /usr/bin/demo 2>&1'
e verify sh -c 'dpkg --root=inst --force-not-root -V demo 2>&1 | head -3'
e conf-changed sh -c 'echo changed > inst/etc/demo/demo.conf; dpkg --root=inst --force-not-root -V demo 2>&1 | head -3'
e remove dpkg --force-not-root --force-script-chrootless --root=inst -r demo
e after-remove sh -c 'cd inst && find usr etc -type f -o -type l | sort | tr "\n" " "'
e purge dpkg --force-not-root --force-script-chrootless --root=inst -P demo
e after-purge sh -c 'cd inst && find etc -type f | sort | tr "\n" " "'
e status-after sh -c 'dpkg --root=inst --force-not-root -s demo 2>&1 | head -2'
