# What the tools that people run to work with files say, run in a directory of their own: each line is the label of a command, its status and what it printed (with the lines of that joined by "|").  The same script is run by the host's shell on the host's kernel and by it under simulacra, which are both given the directory.
mkdir -p "$1" && cd "$1" || exit 2
umask 022
root=$(pwd -P)
e() {
	label=$1
	shift
	out=$("$@" 2>&1)
	rc=$?
	printf '%s: rc=%s %s\n' "$label" "$rc" "$(printf %s "$out" | tr '\n' '|' | sed "s|$root|ROOT|g")"
}

e mkdir-p mkdir -p a/b/c
e is-dir test -d a/b/c
printf hello > a/f
e cp cp a/f a/g
e cat cat a/g
e cp-a cp -a a a2
e diff-r diff -r a a2
e ln ln a/f a/h
e stat-links stat -c '%F %a %h %s' a/f
e ln-s ln -s f a/s
e readlink readlink a/s
e mv mv a/g a/b/g
e ls ls a a/b
e find sh -c 'find a a2 | sort'
e rm-rf rm -rf a2
e gone test ! -e a2
e touch touch -d @1000000000 a/f
e mtime stat -c %Y a/f
e mtime-of-the-link-target stat -L -c %Y a/s
e chmod chmod 600 a/f
e mode stat -c %a a/f
e chmod-r chmod -R go-w a
e modes-after-chmod-r sh -c 'find a -type d -o -type f | sort | while read p; do printf "%s=%s " "$p" "$(stat -c %a "$p")"; done'
e tar sh -c 'tar cf t.tar a && tar tf t.tar | sort'
e untar sh -c 'mkdir x && tar xf t.tar -C x && find x | sort'
e untar-modes sh -c 'cd x && find . -type f | sort | while read p; do printf "%s=%s " "$p" "$(stat -c %a "$p")"; done'
e sed-i sh -c 'printf "a\nb\n" > s && sed -i s/a/z/ s && cat s'
e sort sh -c 'printf "b\na\nb\n" | sort | uniq -c'
e install install -m 755 a/f a/inst
e install-mode stat -c %a a/inst
e install-d install -d -m 750 q/r/s
e install-d-mode sh -c 'stat -c %a q q/r q/r/s'
e dd sh -c 'dd if=/dev/zero of=z bs=1k count=3 2>/dev/null; stat -c %s z'
e truncate sh -c 'truncate -s 100 z && stat -c %s z'
e head sh -c 'head -c 5 z | wc -c'
e cmp cmp a/f a/inst
e glob sh -c 'echo a/*'
e cd-and-pwd sh -c 'cd a/b/c && pwd && cd ../.. && pwd'
e symlinked-cwd sh -c 'ln -s a/b/c lnk && cd lnk && pwd -P && pwd && cd .. && pwd'
e realpath realpath a/s
e readlink-f readlink -f lnk/../g
e fd-after-rm sh -c 'exec 3>tmp; rm tmp; echo hi >&3; test ! -e tmp && echo gone'
e rename-over sh -c 'echo one > r1; echo two > r2; mv -f r1 r2; cat r2; test ! -e r1 && echo moved'
e mv-dir sh -c 'mkdir md && echo x > md/f && mv md md2 && cat md2/f'
e mv-dir-over-empty sh -c 'mkdir d1 d2 && echo x > d1/f && mv d1 d2 && ls d2'
e rmdir-nonempty rmdir a
e rm-nonempty-dir-fails rm a
e rm-f-missing rm -f nothing
e mkdir-mode sh -c 'mkdir -m 700 m7 && stat -c %a m7'
e umask-file sh -c 'umask 077; touch um; stat -c %a um'
e ls-l ls -l --time-style=+%s a/f
e ls-ld stat -c '%A %U %G' a/b
e stat-dev stat -c '%F' /dev/null
e touch-no-create touch -c nothing
e touch-r sh -c 'touch -r a/f newer && stat -c %Y newer'
e cp-preserve cp -p a/f a/pf
e cp-preserve-mtime stat -c %Y a/pf
e cp-r-links sh -c 'cp -a a/s a/s2 && readlink a/s2'
e cp-h sh -c 'cp -L a/s a/copy-of-link && stat -c %F a/copy-of-link'
e ln-f sh -c 'echo n > lf1 && echo o > lf2 && ln -f lf1 lf2 && cat lf2 && stat -c %h lf1'
e find-xdev sh -c 'find a -xdev -type f | sort'
e find-newer sh -c 'find a -newer a/inst -type f | sort'
e find-size sh -c 'find a -type f -size -1c | sort'
e du-apparent sh -c 'du -sb a/f a/inst | cut -f1'
e wc sh -c 'wc -c < a/f'
e chown-self chown "$(id -u):$(id -g)" a/f
e chown-other sh -c 'chown 0:0 a/f 2>&1 | sed "s/^.*: //"'
e mkfifo sh -c 'mkfifo ff && stat -c %F ff'
e ls-dot ls -a b 2>/dev/null
e env-tmp sh -c 'f=$(mktemp -p . XXXXXX) && test -f "$f" && echo made && rm "$f"'
e mktemp-d sh -c 'd=$(mktemp -d -p . XXXXXX) && test -d "$d" && echo made && rmdir "$d"'
e script sh -c 'printf "#!/bin/sh\necho ran\n" > sc && chmod +x sc && ./sc'
e script-no-x sh -c 'printf "#!/bin/sh\necho ran\n" > sc2 && ./sc2 2>&1 | sed "s/^.*: //"'
e shebang-missing sh -c 'printf "#!/nonexistent\n" > sc3 && chmod +x sc3 && ./sc3 2>&1 | sed "s/^.*: //"'
