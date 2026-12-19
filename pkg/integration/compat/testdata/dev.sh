# What a developer's tools say, in a directory of their own: a git repository that is made, changed, branched, merged, packed and cloned; a C program that is built by hand and by make, and built again when a file is touched; and perl and gzip on what they made.  Each line is the label of a command, its status and what it printed.
mkdir -p "$1" && cd "$1" || exit 2
umask 022
root=$(pwd -P)
export HOME="$root" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.com GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.com
export GIT_AUTHOR_DATE=2020-01-01T00:00:00Z GIT_COMMITTER_DATE=2020-01-01T00:00:00Z
export LC_ALL=C
e() {
	label=$1
	shift
	out=$("$@" 2>&1)
	rc=$?
	printf '%s: rc=%s %s\n' "$label" "$rc" "$(printf %s "$out" | tr '\n' '|' | sed "s|$root|ROOT|g")"
}

e git-init git init -q -b main repo
cd repo
printf 'one\n' > a.txt
mkdir d
printf 'two\n' > d/b.txt
e add git add -A
e commit git commit -q -m first
e log git log --format='%H %s'
printf 'one\nmore\n' > a.txt
e status-modified git status --short
e diff-stat git diff --stat
e commit-all git commit -q -a -m second
e switch-new git switch -q -c feature
printf 'feature\n' > f.txt
e add-feature git add f.txt
e commit-feature git commit -q -m feature
e switch-main git switch -q main
printf 'main\n' > m.txt
e add-main git add m.txt
e commit-main git commit -q -m main
e merge git merge -q --no-edit feature
e log-graph git log --graph --format='%h %s'
e ls-files git ls-files
e cat-file sh -c 'git cat-file -p HEAD:a.txt'
e gc git gc -q
e fsck git fsck --no-progress
e count-loose sh -c 'ls .git/objects | grep -c "^[0-9a-f][0-9a-f]$"'
e pack-present sh -c 'ls .git/objects/pack | sed "s/pack-[0-9a-f]*/pack-X/" | sort | tr "\n" " "'
e clone git clone -q . ../clone
e clone-content cat ../clone/a.txt ../clone/f.txt
e clone-log sh -c 'cd ../clone && git log --format=%s | tr "\n" " "'
e archive sh -c 'git archive HEAD | tar t | sort | tr "\n" " "'
printf 'wip\n' > a.txt
e stash git stash -q
e stash-clean sh -c 'git status --short | wc -l'
e stash-pop git stash pop -q
e stash-content cat a.txt
e checkout-file git checkout -q -- a.txt
e restored cat a.txt
e many-files sh -c 'mkdir many && i=0 && while [ $i -lt 120 ]; do echo $i > many/f$i; i=$((i+1)); done && git add many && git commit -q -m many && git ls-files many | wc -l'
e status-clean git status --short
e rm-and-status sh -c 'git rm -q -r many && git status --short | wc -l'
e reset-hard git reset -q --hard HEAD
e rebase-onto git rebase -q main
e tag git tag v1
e describe git describe --tags
e blame git blame -s a.txt
e config git config --local core.filemode
e diff-names git diff --name-status HEAD~1 HEAD
cd ..

cat > hello.c <<'C'
#include <stdio.h>
int add(int, int);
int main(void) { printf("hello %d\n", add(2, 3)); return 0; }
C
printf 'int add(int a, int b) { return a + b; }\n' > add.c
printf 'all: hello\nhello: hello.o add.o\n\tcc -o hello hello.o add.o\n%%.o: %%.c\n\tcc -c -o $@ $<\nclean:\n\trm -f hello *.o\n' > Makefile
e cc-by-hand sh -c 'cc -o byhand hello.c add.c && ./byhand'
e make make
e make-runs ./hello
e make-again make
e touch-and-make sh -c 'touch -d  add.o && make'
e make-j sh -c 'make clean && make -j2 all'
e make-clean make clean
e objects-gone sh -c 'ls *.o 2>&1 | sed "s/.*: //"'
e cc-object-modes sh -c 'cc -c -o m.o add.c && stat -c %a m.o'
e ar sh -c 'cc -c -o a1.o add.c && ar rcs libx.a a1.o && ar t libx.a'
e ld-static sh -c 'cc -o linked hello.c libx.a && ./linked'

e gzip sh -c 'printf "gzip me\n" > g.txt && gzip -k g.txt && gunzip -c g.txt.gz && ls g.txt*'
e perl-i sh -c 'printf "x1\nx2\n" > p.txt && perl -pi -e "s/x/y/" p.txt && cat p.txt'
e perl-find perl -MFile::Find -e 'my @f; find(sub { push @f, $File::Find::name if -f }, "repo/d"); print join(",", sort @f)'
e awk sh -c 'printf "1 2\n3 4\n" | awk "{s+=\$1*\$2} END {print s}"'
e xargs sh -c 'printf "a\nb\n" | xargs -I{} echo got-{}'
e find-exec sh -c 'find repo/d -type f -exec cat {} \;'
e sha sh -c 'sha256sum hello.c | cut -c1-16'
