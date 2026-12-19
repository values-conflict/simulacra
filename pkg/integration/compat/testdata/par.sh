# What a layer does when several tasks work in it at the same time: files made, appended to, moved, linked and removed by eight at once, directories made by all of them, counters under a lock, a FIFO between producers and a consumer, a read of a tree by eight, and a build with `make -j8` of thirty files.  Each line is the label of a command, its status and what it printed; what is printed is what has to be so however the tasks are ordered.
mkdir -p "$1" && cd "$1" || exit 2
umask 022
root=$(pwd -P)
export LC_ALL=C
e() {
	label=$1
	shift
	out=$("$@" 2>&1)
	rc=$?
	printf '%s: rc=%s %s\n' "$label" "$rc" "$(printf %s "$out" | tr '\n' '|' | sed "s|$root|ROOT|g")"
}

e par-write sh -c 'seq 1 200 | xargs -P8 -I{} sh -c "echo {} > f{}" && ls | wc -l'
e par-content sh -c 'cat f* | sort -n | sha256sum | cut -c1-16'
e par-stat sh -c 'seq 1 200 | xargs -P8 -I{} stat -c %s f{} | sort | uniq -c | tr -s " " | tr "\n" ","'
e par-mkdir-p sh -c 'for i in 1 2 3 4 5 6 7 8; do mkdir -p deep/a/b/c/d & done; wait; test -d deep/a/b/c/d && echo ok'
e par-append sh -c 'for i in 1 2 3 4 5 6 7 8; do (j=0; while [ $j -lt 50 ]; do echo $i >> log; j=$((j+1)); done) & done; wait; wc -l < log'
e par-append-lines sh -c 'sort log | uniq -c | tr -s " " | tr "\n" ","'
e par-rename sh -c 'seq 1 200 | xargs -P8 -I{} mv f{} g{} && ls g* | wc -l && ls f* 2>/dev/null | wc -l'
e par-ln sh -c 'seq 1 200 | xargs -P8 -I{} ln g{} h{} && stat -c %h g1 g200 | tr "\n" " "'
e par-ln-s sh -c 'seq 1 200 | xargs -P8 -I{} ln -s g{} s{} && cat s7 s199 | tr "\n" " "'
e par-rm sh -c 'ls g* | xargs -P8 rm && ls | grep -c "^g"; stat -c %h h1'
e par-create-same-name sh -c 'for i in 1 2 3 4 5 6 7 8; do (set -C; { echo $i > one; } 2>/dev/null) & done; wait; wc -l < one'
e par-rename-same-target sh -c 'for i in 1 2 3 4 5 6 7 8; do echo $i > t$i; done; for i in 1 2 3 4 5 6 7 8; do mv t$i target 2>/dev/null & done; wait; wc -l < target; ls t* 2>/dev/null | wc -l'
e par-unlink-and-create sh -c 'for i in 1 2 3 4 5 6 7 8; do (j=0; while [ $j -lt 300 ]; do echo x > churn; rm -f churn; j=$((j+1)); done) & done; wait; ls churn 2>/dev/null | wc -l'
e par-flock sh -c 'echo 0 > counter; for i in 1 2 3 4 5 6 7 8; do (j=0; while [ $j -lt 25 ]; do flock counter.lock sh -c "n=\$(cat counter); echo \$((n+1)) > counter"; j=$((j+1)); done) & done; wait; cat counter'
e par-fifo sh -c 'mkfifo ff; exec 9<>ff; (for i in 1 2 3 4 5 6 7 8; do (seq 1 50 | sed "s/^/p$i-/" > ff) & done; wait) & head -n 400 ff | wc -l; wait'
e par-pipelines sh -c 'for i in 1 2 3 4 5 6 7 8; do (seq 1 500 | sort -rn | head -1 > out$i) & done; wait; cat out* | sort | uniq -c | tr -s " " | tr "\n" ","'
e par-read-tree sh -c 'find /usr/include -type f | head -300 | sort | xargs -P8 -n 20 sha256sum | sort | sha256sum | cut -c1-16'
e par-cp-tree sh -c 'mkdir src && seq 1 100 | xargs -P8 -I{} sh -c "mkdir -p src/d{} && echo {} > src/d{}/f" && cp -a src dst && diff -r src dst && find dst -type f | wc -l'
e par-rm-tree sh -c 'rm -rf src dst && ls | grep -c "^\(src\|dst\)$"'

mkdir build
i=1
while [ $i -le 30 ]; do
	printf 'int f%d(void) { return %d; }\n' $i $i > build/f$i.c
	i=$((i + 1))
done
{
	printf 'int main(void) { return 0; }\n'
} > build/main.c
{
	printf 'SRC := $(wildcard *.c)\nOBJ := $(SRC:.c=.o)\nprog: $(OBJ)\n\tcc -o prog $(OBJ)\n%%.o: %%.c\n\tcc -c -o $@ $<\n'
} > build/Makefile
e make-j8 sh -c 'cd build && make -j8 >/dev/null && ./prog && echo built && ls *.o | wc -l'
e make-j8-again sh -c 'cd build && make -j8'
e make-j8-touch sh -c 'cd build && touch -d @1000000000 f3.o f17.o && make -j8 2>&1 | grep -c "^cc -c"'
