/* What a program is told when the supervisor that gives it its files has no descriptor of its own to spare, which only the supervisor's own limit makes of it: the files of a tree each hold one of the supervisor's, so the program makes them until none is left, and then opens one that is there and makes another, each with fewer than before, and the open is refused (EIO, EMFILE where there is not even one for the file) without the program being given a descriptor that it did not open: its standard input is where it was, and the next open is the lowest free one.  What each step runs out of is the same on every host, since what the supervisor holds for it is the file's own descriptor, the one the description is made through, and the one that it is sent over.  Given the directory of the tree as its first argument. */
#include <sys/resource.h>

/* the descriptor that an open gives, or the error as a negative number; the descriptor is closed at once */
static int attempt(const char *path, int flags) {
	int fd = open(path, flags, 0600);
	int r = fd < 0 ? -errno : fd;
	if (fd >= 0) close(fd);
	return r;
}

static void say(const char *label, int r) {
	if (r < 0) printf("%s: %s\n", label, errname(-r));
	else printf("%s: ok\n", label);
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	char name[32];

	/* files are made until the supervisor cannot give the guest one */
	int made = 0, r = 0;
	for (; made < 4000; made++) {
		snprintf(name, sizeof name, "made%d", made);
		if ((r = attempt(name, O_RDWR | O_CREAT)) < 0) break;
	}
	if (r >= 0) {
		printf("no limit: %d files made\n", made);
		return 1;
	}
	say("make-until-one-is-refused", r);

	/* each refusal that follows is of a call further on in the hand-over: what is to be sent over, the one it is sent through, the socket it is received on, the file itself */
	say("open-1", attempt("made0", O_RDONLY));
	say("make-1", attempt("one", O_RDWR | O_CREAT));
	say("open-2", attempt("made0", O_RDONLY));
	say("make-2", attempt("two", O_RDWR | O_CREAT));
	say("open-3", attempt("made0", O_RDONLY));
	say("make-3", attempt("three", O_RDWR | O_CREAT));
	say("make-4", attempt("four", O_RDWR | O_CREAT));

	/* what a refusal leaves: the standard input is the program's own still, and the next number is the lowest */
	say("standard-input-kept", fcntl(0, F_GETFD));
	N("lowest-descriptor", attempt("/dev/null", O_RDONLY));

	/* files that are let go give the supervisor its descriptors back */
	for (int i = 1; i <= 4; i++) {
		snprintf(name, sizeof name, "made%d", i);
		if (unlink(name) < 0) printf("unlink %d: %s\n", i, errname(errno));
	}
	N("open-after", attempt("made0", O_RDONLY));
	N("make-after", attempt("five", O_RDWR | O_CREAT));
	return 0;
}
