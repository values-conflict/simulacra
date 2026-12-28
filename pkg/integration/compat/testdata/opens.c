/* What a program is given when it opens a file: the number of the descriptor, which is the lowest that is free however the file is made (a program that closes its standard input and opens a file to put there is given 0), the flags that the descriptor has, what is refused of a file with no name, and what the program is told when it has no descriptor to spare. */
#include <sys/resource.h>
#include <sys/wait.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}

	/* the number, with the lowest free one taken each time */
	N("create-number", open("a", O_CREAT | O_WRONLY, 0644));
	N("open-number", open("a", O_RDONLY));
	N("open-number-again", open("a", O_RDONLY));
	close(3);
	N("open-number-after-a-close", open("a", O_RDONLY));
	close(0);
	N("open-number-after-closing-0", open("a", O_RDONLY));
	close(4);
	close(3);
	N("open-number-after-two-closes", open("a", O_RDONLY));
	N("create-number-after-two-closes", open("b", O_CREAT | O_WRONLY, 0644));

	/* what the descriptor has: the close-on-exec flag is its own, and not the one of the descriptor that the file came by */
	int plain = open("a", O_RDONLY), cloexec = open("a", O_RDONLY | O_CLOEXEC);
	N("flags-plain", fcntl(plain, F_GETFD));
	N("flags-cloexec", fcntl(cloexec, F_GETFD));
	N("status-plain", fcntl(plain, F_GETFL) & O_ACCMODE);
	int appending = open("b", O_WRONLY | O_APPEND);
	N("status-append", fcntl(appending, F_GETFL) & (O_ACCMODE | O_APPEND));
	close(plain);
	close(cloexec);
	close(appending);

	/* a file with no name is refused as the kernel refuses it, whatever the layer is */
	mkdir("ro", 0555);
	opn("tmpfile-read-only", ".", O_TMPFILE | O_RDONLY, 0600);
	opn("tmpfile-with-create", ".", O_TMPFILE | O_RDWR | O_CREAT, 0600);
	opn("tmpfile-in-a-file", "a", O_TMPFILE | O_RDWR, 0600);
	opn("tmpfile-in-a-missing-directory", "nodir", O_TMPFILE | O_RDWR, 0600);
	opn("tmpfile-in-a-directory-that-is-not-written", "ro", O_TMPFILE | O_RDWR, 0600);

	/* with no descriptor to spare, which is a limit that the program has set itself: 0 free is the error that says so, and a file that has a number to be given is opened */
	for (int free = 0; free <= 2; free += 2) {
		fflush(stdout);
		pid_t child = fork();
		if (child == 0) {
			for (int fd = 3; fd < 64; fd++) close(fd);
			struct rlimit limit = {3 + free, 3 + free};
			if (setrlimit(RLIMIT_NOFILE, &limit) < 0) _exit(2);
			char label[64];
			snprintf(label, sizeof label, "open-with-%d-free", free);
			int fd = open("a", O_RDONLY);
			if (fd < 0) printf("%s: %s\n", label, errname(errno));
			else printf("%s: ok\n", label), close(fd);
			snprintf(label, sizeof label, "create-with-%d-free", free);
			fd = open("c", O_CREAT | O_WRONLY, 0644);
			if (fd < 0) printf("%s: %s\n", label, errname(errno));
			else printf("%s: ok\n", label), close(fd);
			fflush(stdout);
			_exit(0);
		}
		int status = 0;
		if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) printf("child-with-%d-free: failed\n", free);
	}
	return 0;
}
