/* What a thread is left sharing with the others of its process after it has unshared its descriptor table or its working directory, which are the guest's own in the supervisor's record: what the thread sees of the other threads' changes before the call, and what it does not see after.  The helpers are in common.h, which is put before this. */
#include <pthread.h>
#include <sched.h>

static pthread_barrier_t barrier;

/* what the thread did, which the main thread says for it when it is its turn: the number that a call gave, or the error that it gave, negated */
#define R(call) ({ long r_ = (long)(call); r_ < 0 ? -(long)errno : r_; })
static long t_unshare_files, t_open_in_shared, t_open_after_unshare, t_close_after_unshare, t_open_again, t_open_third;
static long t_unshare_fs, t_chdir_in_shared, t_marker_after_unshare_fs, t_chdir_after_unshare_fs, t_marker_after_chdir;

static void *thread_main(void *arg) {
	/* before: the descriptor table and the directory are the process's */
	t_open_in_shared = R(open("a", O_RDONLY)); /* 4: main holds 3 */
	pthread_barrier_wait(&barrier); /* 1: main looks at it */
	pthread_barrier_wait(&barrier); /* 2: main has closed it */

	t_unshare_files = R(unshare(CLONE_FILES));
	t_close_after_unshare = R(close(3)); /* main's own copy of 3 stays */
	t_open_after_unshare = R(open("b", O_RDONLY)); /* the lowest free number of this table: 3 */
	pthread_barrier_wait(&barrier); /* 3: main looks at what is its own */
	pthread_barrier_wait(&barrier); /* 4 */
	t_open_again = R(open("b", O_RDONLY));
	t_open_third = R(open("b", O_RDONLY));
	pthread_barrier_wait(&barrier); /* 5 */
	pthread_barrier_wait(&barrier); /* 6: main waits at a directory that the thread moved it to */

	t_chdir_in_shared = R(chdir("sub"));
	pthread_barrier_wait(&barrier); /* 7: main looks at where it is */
	pthread_barrier_wait(&barrier); /* 8 */
	t_unshare_fs = R(unshare(CLONE_FS));
	t_chdir_after_unshare_fs = R(chdir(".."));
	t_marker_after_unshare_fs = R(access("marker", F_OK)); /* the thread has left sub */
	pthread_barrier_wait(&barrier); /* 9: main looks at where it is */
	pthread_barrier_wait(&barrier); /* 10 */
	t_marker_after_chdir = R(access("marker", F_OK));
	return 0;
}

static void result(const char *label, long r) {
	if (r < 0) printf("%s: %s\n", label, errname(-r));
	else printf("%s: %ld\n", label, r);
}

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) return 2;
	put("a", "a");
	put("b", "b");
	mkdir("sub", 0755);
	put("sub/marker", "m");

	int fd = open("a", O_RDONLY); /* 3 */
	pthread_barrier_init(&barrier, 0, 2);
	pthread_t thread;
	if (pthread_create(&thread, 0, thread_main, 0) != 0) return 2;

	/* a descriptor that a thread opens is one of the process, so long as the table is shared */
	pthread_barrier_wait(&barrier); /* 1 */
	result("thread-opens-in-the-shared-table", t_open_in_shared);
	N("main-sees-the-thread's-descriptor", fcntl(4, F_GETFD));
	close(4);
	pthread_barrier_wait(&barrier); /* 2 */

	/* after the thread has unshared its table, its closes and opens are its own */
	pthread_barrier_wait(&barrier); /* 3 */
	result("thread-unshares-its-descriptors", t_unshare_files);
	result("thread-closes-3-in-its-own-table", t_close_after_unshare);
	result("thread-opens-the-lowest-free-in-its-own-table", t_open_after_unshare);
	N("main-keeps-3-after-the-thread-closed-its-own", fcntl(fd, F_GETFD));
	N("main-opens-the-lowest-free-in-its-own-table", open("b", O_RDONLY));
	pthread_barrier_wait(&barrier); /* 4 */
	pthread_barrier_wait(&barrier); /* 5 */
	result("thread-opens-another", t_open_again);
	result("thread-opens-a-third", t_open_third);
	N("main-does-not-see-the-thread's-third", fcntl(5, F_GETFD)); /* main has 0 to 4 */
	pthread_barrier_wait(&barrier); /* 6 */

	/* the directory is the process's while it is shared: a thread that moves it moves the process's */
	pthread_barrier_wait(&barrier); /* 7 */
	result("thread-changes-directory", t_chdir_in_shared);
	N("main-is-where-the-thread-went", access("marker", F_OK));
	pthread_barrier_wait(&barrier); /* 8 */

	/* and once the thread has unshared it, it is its own */
	pthread_barrier_wait(&barrier); /* 9 */
	result("thread-unshares-its-directory", t_unshare_fs);
	result("thread-changes-its-own-directory", t_chdir_after_unshare_fs);
	result("thread-has-left-the-marker", t_marker_after_unshare_fs);
	N("main-stays-where-it-was", access("marker", F_OK));
	pthread_barrier_wait(&barrier); /* 10 */
	pthread_join(thread, 0);
	result("thread-is-still-away-from-the-marker", t_marker_after_chdir);
	return 0;
}
