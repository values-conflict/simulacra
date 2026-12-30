/* what a program sees of the unix sockets it makes and connects to: the names that it binds, connects to and is told of, what a name that is not a socket, or one that may not be written to, answers, the identity of a peer, and what is sent with a message (a descriptor, credentials).  The program is given the path of a socket that something else is listening on, and the directory of one whose path is too long to be an address, which can be reached only by its name in that directory.  The helpers are in common.h, which is put before this. */
#include <signal.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/uio.h>

static void yes(const char *label, int cond) { printf("%s: %s\n", label, cond ? "yes" : "no"); }

/* the address of the socket with this name, and its length */
static socklen_t named(struct sockaddr_un *a, const char *path) {
	memset(a, 0, sizeof *a);
	a->sun_family = AF_UNIX;
	strcpy(a->sun_path, path);
	return offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1;
}

/* an abstract name: a zero, and then the bytes of it */
/* the abstract names are the host's, whoever runs the program, and the programs are run at the same time: each has a name of its own */
static socklen_t abstract(struct sockaddr_un *a, const char *name) {
	static char unique[17];
	if (!unique[0]) {
		unsigned char random[8];
		if (getrandom(random, sizeof random, 0) != sizeof random) exit(2);
		for (int i = 0; i < 8; i++) sprintf(unique + 2 * i, "%02x", random[i]);
	}
	char full[64];
	snprintf(full, sizeof full, "%s-%s", name, unique);
	memset(a, 0, sizeof *a);
	a->sun_family = AF_UNIX;
	memcpy(a->sun_path + 1, full, strlen(full));
	return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(full);
}

/* what the socket says its own name is (which = 0) or its peer's (1): the length, and the name if it is one of a path */
static void who(const char *label, int fd, int which, const char *want) {
	struct sockaddr_un a;
	socklen_t len = sizeof a;
	memset(&a, 0, sizeof a);
	int r = which ? getpeername(fd, (struct sockaddr *)&a, &len) : getsockname(fd, (struct sockaddr *)&a, &len);
	if (r < 0) {
		printf("%s: %s\n", label, errname(errno));
		return;
	}
	int path = len > offsetof(struct sockaddr_un, sun_path) && a.sun_path[0] != 0;
	printf("%s: len %d family %d %s%s\n", label, (int)len, a.sun_family, path ? "path " : len > 2 ? "abstract " : "unnamed ", want ? (path && !strcmp(a.sun_path, want) ? "as bound" : "other") : "");
}

static int listener(const char *path, int type) {
	struct sockaddr_un a;
	socklen_t len = named(&a, path);
	int s = socket(AF_UNIX, type, 0);
	if (bind(s, (struct sockaddr *)&a, len) < 0 || (type == SOCK_STREAM && listen(s, 4) < 0)) {
		printf("listener %s: %s\n", path, errname(errno));
		exit(2);
	}
	return s;
}

static int dial(const char *path, int type) {
	struct sockaddr_un a;
	socklen_t len = named(&a, path);
	int s = socket(AF_UNIX, type, 0);
	if (connect(s, (struct sockaddr *)&a, len) < 0) {
		close(s);
		return -1;
	}
	return s;
}

int main(int argc, char **argv) {
	char buf[256];
	if (argc < 4) return 2;
	umask(022);
	mkdir(argv[1], 0755);
	if (chdir(argv[1]) < 0) {
		perror("chdir");
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);

	/* a stream socket, by a name in this directory */
	int l = listener("s1", SOCK_STREAM);
	st("s1", "s1");
	who("listener-name", l, 0, "s1");
	{
		struct sockaddr_un a;
		socklen_t len = named(&a, "s1");
		int again = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-name-taken", bind(again, (struct sockaddr *)&a, len));
		T("bind-twice", bind(l, (struct sockaddr *)&a, len));
		close(again);
	}
	int c = dial("s1", SOCK_STREAM);
	yes("connect", c >= 0);
	int a = accept(l, 0, 0);
	yes("accept", a >= 0);
	who("client-name", c, 0, 0);
	who("client-peer", c, 1, "s1");
	who("accepted-name", a, 0, "s1");
	who("accepted-peer", a, 1, 0);
	N("send", send(c, "hello", 5, 0));
	N("recv", recv(a, buf, sizeof buf, 0));
	{
		struct ucred cred;
		socklen_t len = sizeof cred;
		T("peercred", getsockopt(a, SOL_SOCKET, SO_PEERCRED, &cred, &len));
		yes("peercred-is-the-client", cred.pid == getpid() && cred.uid == getuid() && cred.gid == getgid());
		len = sizeof cred;
		getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &len);
		yes("peercred-of-the-client", cred.pid == getpid() && cred.uid == getuid() && cred.gid == getgid());
	}
	{
		/* the name that accept and recvfrom are given room for */
		struct sockaddr_un from;
		socklen_t len = sizeof from;
		int a2 = -1, c2 = dial("s1", SOCK_STREAM);
		a2 = accept(l, (struct sockaddr *)&from, &len);
		yes("accept-with-address", a2 >= 0 && len == offsetof(struct sockaddr_un, sun_path) || a2 >= 0 && len == 2);
		close(a2);
		close(c2);
		c2 = dial("s1", SOCK_STREAM);
		len = 6; /* room for the family and four bytes */
		memset(&from, 0, sizeof from);
		a2 = accept(l, (struct sockaddr *)&from, &len);
		printf("accept-little-room: %s\n", a2 >= 0 ? "ok" : errname(errno));
		close(a2);
		close(c2);
	}
	close(a);
	close(c);

	/* what a name may not be: each call is made of a socket that has none yet */
	{
		struct sockaddr_un addr;
		socklen_t len;
		put("plain", "x");
		mkdir("dir", 0755);
#define BIND(label, path) do { len = named(&addr, path); int s_ = socket(AF_UNIX, SOCK_STREAM, 0); T(label, bind(s_, (struct sockaddr *)&addr, len)); close(s_); } while (0)
#define CONNECT(label, path) do { len = named(&addr, path); int s_ = socket(AF_UNIX, SOCK_STREAM, 0); T(label, connect(s_, (struct sockaddr *)&addr, len)); close(s_); } while (0)
		CONNECT("connect-to-a-file", "plain");
		BIND("bind-to-a-file", "plain");
		CONNECT("connect-to-a-directory", "dir");
		CONNECT("connect-to-nothing", "missing");
		CONNECT("connect-to-the-device-directory", "/dev");
		T("mknod-socket", mknod("ms", S_IFSOCK | 0644, 0));
		st("ms", "ms");
		CONNECT("connect-to-a-socket-nothing-is-bound-to", "ms");
		BIND("bind-to-a-socket-nothing-is-bound-to", "ms");
		BIND("bind-in-a-missing-directory", "nodir/s");
		BIND("bind-below-a-file", "plain/s");
		CONNECT("connect-below-a-file", "plain/s");
		BIND("bind-with-a-trailing-slash", "s2/");
		CONNECT("connect-with-a-trailing-slash", "s1/");
		BIND("bind-to-dot", ".");
		BIND("bind-to-a-directory", "dir");
		memset(&addr, 0, sizeof addr);
		addr.sun_family = AF_UNIX;
		memset(addr.sun_path, 'n', sizeof addr.sun_path);
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-to-a-name-with-no-end", bind(s, (struct sockaddr *)&addr, sizeof addr));
		close(s);
		s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("connect-to-a-name-with-no-end", connect(s, (struct sockaddr *)&addr, sizeof addr));
		close(s);
	}

	/* who may connect: a socket is written to to be connected to */
	{
		int s = listener("s3", SOCK_STREAM);
		T("chmod-no-write", chmod("s3", 0444));
		int cl = dial("s3", SOCK_STREAM);
		printf("connect-without-write-access: %s\n", cl >= 0 ? "ok" : errname(errno));
		if (cl >= 0) close(cl);
		T("chmod-write", chmod("s3", 0200));
		cl = dial("s3", SOCK_STREAM);
		printf("connect-with-write-access: %s\n", cl >= 0 ? "ok" : errname(errno));
		if (cl >= 0) close(cl);
		T("chmod-none", chmod("s3", 0));
		cl = dial("s3", SOCK_STREAM);
		printf("connect-with-no-access: %s\n", cl >= 0 ? "ok" : errname(errno));
		if (cl >= 0) close(cl);
		close(s);
		/* the name stays when the socket is closed: it is a file */
		st("s3-after-close", "s3");
		T("s3-is-in-the-way", unlink("s3"));
		cl = dial("s3", SOCK_STREAM);
		yes("connect-after-unlink", cl >= 0);
	}
	{
		/* a name that is a file of the tree, bound to nothing any more */
		int s = listener("s4", SOCK_STREAM);
		close(s);
		int cl = dial("s4", SOCK_STREAM);
		printf("connect-to-a-closed-socket: %s\n", cl >= 0 ? "ok" : errname(errno));
		T("unlink-closed", unlink("s4"));
		s = listener("s4", SOCK_STREAM);
		yes("bind-after-unlink", s >= 0);
		close(s);
	}

	/* a directory that may not be written to, or whose group is the one that new files take */
	{
		struct sockaddr_un addr;
		mkdir("ro", 0755);
		socklen_t len = named(&addr, "ro/s");
		chmod("ro", 0555);
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-in-a-directory-that-is-read-only", bind(s, (struct sockaddr *)&addr, len));
		chmod("ro", 0755);
		mkdir("sg", 0755);
		chmod("sg", 02755);
		len = named(&addr, "sg/s");
		T("bind-in-a-setgid-directory", bind(s, (struct sockaddr *)&addr, len));
		st("sg/s", "sg/s");
		close(s);
	}

	/* the names that are not of a path */
	{
		struct sockaddr_un addr;
		socklen_t len = abstract(&addr, "socks-abstract");
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-abstract", bind(s, (struct sockaddr *)&addr, len));
		listen(s, 1);
		who("abstract-name", s, 0, 0);
		int s2 = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-abstract-taken", bind(s2, (struct sockaddr *)&addr, len));
		int cl = socket(AF_UNIX, SOCK_STREAM, 0);
		T("connect-abstract", connect(cl, (struct sockaddr *)&addr, len));
		who("abstract-peer", cl, 1, 0);
		close(cl);
		close(s2);
		close(s);
		s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("autobind", bind(s, (struct sockaddr *)&(struct sockaddr_un){.sun_family = AF_UNIX}, sizeof(sa_family_t)));
		{
			struct sockaddr_un got;
			socklen_t glen = sizeof got;
			getsockname(s, (struct sockaddr *)&got, &glen);
			printf("autobind-name: len %d abstract %d\n", (int)glen, got.sun_path[0] == 0);
		}
		close(s);
	}

	/* the size that an address is given with */
	{
		struct sockaddr_un addr;
		socklen_t len = named(&addr, "s5");
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		T("bind-length-too-big", bind(s, (struct sockaddr *)&addr, sizeof(struct sockaddr_storage) + 1));
		T("bind-length-negative", bind(s, (struct sockaddr *)&addr, (socklen_t)-1));
		T("bind-length-short", bind(s, (struct sockaddr *)&addr, 1));
		T("connect-length-too-big", connect(s, (struct sockaddr *)&addr, sizeof(struct sockaddr_storage) + 1));
		T("connect-length-negative", connect(s, (struct sockaddr *)&addr, (socklen_t)-1));
		T("bind-not-a-socket", bind(open(".", O_RDONLY), (struct sockaddr *)&addr, len));
		T("connect-not-a-socket", connect(open(".", O_RDONLY), (struct sockaddr *)&addr, len));
		T("bind-no-address", bind(s, 0, len));
		T("connect-no-address", connect(s, 0, len));
		close(s);
	}

	/* datagrams, and the name that each came from */
	{
		struct sockaddr_un addr, from;
		socklen_t len = named(&addr, "d1"), flen;
		int d = socket(AF_UNIX, SOCK_DGRAM, 0);
		T("dgram-bind", bind(d, (struct sockaddr *)&addr, len));
		int unbound = socket(AF_UNIX, SOCK_DGRAM, 0);
		N("sendto-unbound-sender", sendto(unbound, "one", 3, 0, (struct sockaddr *)&addr, len));
		flen = sizeof from;
		N("recvfrom-unbound-sender", recvfrom(d, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen));
		printf("unbound-sender-length: %d\n", (int)flen);
		struct sockaddr_un own;
		socklen_t olen = named(&own, "d2");
		int bound = socket(AF_UNIX, SOCK_DGRAM, 0);
		bind(bound, (struct sockaddr *)&own, olen);
		N("sendto-bound-sender", sendto(bound, "two", 3, 0, (struct sockaddr *)&addr, len));
		memset(&from, 0, sizeof from);
		flen = sizeof from;
		N("recvfrom-bound-sender", recvfrom(d, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen));
		printf("bound-sender: length %d name %s\n", (int)flen, from.sun_path);
		sendto(bound, "three", 5, 0, (struct sockaddr *)&addr, len);
		flen = 5; /* less room than the name takes */
		memset(&from, 0, sizeof from);
		N("recvfrom-little-room", recvfrom(d, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen));
		yes("little-room-length-is-the-name's", flen == 5);
		sendto(bound, "four", 4, 0, (struct sockaddr *)&addr, len);
		{
			struct msghdr m = {0};
			struct iovec iov = {buf, sizeof buf};
			memset(&from, 0, sizeof from);
			m.msg_name = &from;
			m.msg_namelen = sizeof from;
			m.msg_iov = &iov;
			m.msg_iovlen = 1;
			N("recvmsg-bound-sender", recvmsg(d, &m, 0));
			printf("recvmsg-sender: length %d name %s\n", (int)m.msg_namelen, from.sun_path);
		}
		{
			/* sent to a name by a message, and with a name that is wrong */
			struct msghdr m = {0};
			struct iovec iov = {"five", 4};
			m.msg_name = &addr;
			m.msg_namelen = len;
			m.msg_iov = &iov;
			m.msg_iovlen = 1;
			N("sendmsg-to-a-name", sendmsg(bound, &m, 0));
			iov.iov_len = sizeof buf;
			iov.iov_base = buf;
			m.msg_name = 0;
			m.msg_namelen = 0;
			N("recvmsg-no-name-wanted", recvmsg(d, &m, 0));
			struct sockaddr_un missing;
			socklen_t mlen = named(&missing, "nowhere");
			struct iovec out = {"x", 1};
			struct msghdr bad = {.msg_name = &missing, .msg_namelen = mlen, .msg_iov = &out, .msg_iovlen = 1};
			N("sendmsg-to-nothing", sendmsg(bound, &bad, 0));
			bad.msg_namelen = (socklen_t)-1;
			N("sendmsg-name-length-negative", sendmsg(bound, &bad, 0));
			bad.msg_namelen = len;
			bad.msg_name = (void *)8; /* an address that is nothing's */
			N("sendmsg-name-not-an-address", sendmsg(bound, &bad, 0));
			bad.msg_name = &addr;
			bad.msg_iov = (void *)8;
			N("sendmsg-iov-not-an-address", sendmsg(bound, &bad, 0));
		}
		close(bound);
		close(unbound);
		close(d);
	}

	/* more than one message: sendmmsg sends what it is given, or none of it */
	{
		int sv[2];
		socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
		struct iovec iov[2] = {{"aa", 2}, {"bbb", 3}};
		struct mmsghdr v[2] = {{.msg_hdr = {.msg_iov = &iov[0], .msg_iovlen = 1}}, {.msg_hdr = {.msg_iov = &iov[1], .msg_iovlen = 1}}};
		N("sendmmsg-none", sendmmsg(sv[0], v, 0, 0));
		N("sendmmsg-one", sendmmsg(sv[0], v, 1, 0));
		N("sendmsg-the-other", sendmsg(sv[0], &v[1].msg_hdr, 0));
		N("sendmmsg-two", sendmmsg(sv[0], v, 2, 0)); /* the supervisor sends the first of them only */
		N("sendmmsg-length-of-the-first", v[0].msg_len);
		N("sendmmsg-length-of-the-second", v[1].msg_len);
		memset(v, 0, sizeof v);
		v[0].msg_hdr = (struct msghdr){.msg_iov = &iov[0], .msg_iovlen = 1};
		v[1].msg_hdr = (struct msghdr){.msg_iov = &iov[1], .msg_iovlen = 1};
		struct mmsghdr in[2];
		char b0[16], b1[16];
		struct iovec ri[2] = {{b0, sizeof b0}, {b1, sizeof b1}};
		memset(in, 0, sizeof in);
		in[0].msg_hdr.msg_iov = &ri[0];
		in[0].msg_hdr.msg_iovlen = 1;
		in[1].msg_hdr.msg_iov = &ri[1];
		in[1].msg_hdr.msg_iovlen = 1;
		N("recvmmsg", recvmmsg(sv[1], in, 2, MSG_DONTWAIT, 0));
		N("recvmmsg-first-length", in[0].msg_len);
		N("recvmmsg-second-length", in[1].msg_len);
		/* a peer that has gone: nothing is sent, and the count is the error */
		int gone[2];
		socketpair(AF_UNIX, SOCK_STREAM, 0, gone);
		close(gone[1]);
		N("sendmmsg-to-a-closed-peer", sendmmsg(gone[0], v, 1, MSG_NOSIGNAL));
		/* a vector that cannot be written to, which is where the lengths are put */
		void *page = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		memcpy(page, v, sizeof v[0]);
		struct mmsghdr *ro = page;
		ro->msg_hdr.msg_iov = &iov[0];
		ro->msg_hdr.msg_iovlen = 1;
		mprotect(page, 4096, PROT_READ);
		N("sendmmsg-with-a-vector-that-is-read-only", sendmmsg(sv[0], ro, 1, 0));
		close(sv[0]);
		close(sv[1]);
		close(gone[0]);
	}

	/* what is passed with a message */
	{
		int sv[2];
		socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
		int on = 1;
		T("passcred", setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof on));
		struct ucred cred = {getpid(), getuid(), getgid()};
		char control[CMSG_SPACE(sizeof cred)];
		struct iovec iov = {"c", 1};
		struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
		memset(control, 0, sizeof control);
		struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_CREDENTIALS;
		cm->cmsg_len = CMSG_LEN(sizeof cred);
		memcpy(CMSG_DATA(cm), &cred, sizeof cred);
		N("send-credentials", sendmsg(sv[0], &m, 0));
		struct ucred other = {123456789, getuid(), getgid()};
		memcpy(CMSG_DATA(cm), &other, sizeof other);
		N("send-credentials-of-another-process", sendmsg(sv[0], &m, 0));
		other = (struct ucred){getpid(), getuid() + 1, getgid()};
		memcpy(CMSG_DATA(cm), &other, sizeof other);
		N("send-credentials-of-another-user", sendmsg(sv[0], &m, 0));
		other = (struct ucred){getpid(), getuid(), getgid() + 1};
		memcpy(CMSG_DATA(cm), &other, sizeof other);
		N("send-credentials-of-another-group", sendmsg(sv[0], &m, 0));
		other = (struct ucred){0, getuid(), getgid()};
		memcpy(CMSG_DATA(cm), &other, sizeof other);
		N("send-credentials-of-process-zero", sendmsg(sv[0], &m, 0));
		other = (struct ucred){-5, getuid(), getgid()};
		memcpy(CMSG_DATA(cm), &other, sizeof other);
		N("send-credentials-of-a-negative-process", sendmsg(sv[0], &m, 0));
		struct mmsghdr in[3];
		char data[3][4], rc[3][CMSG_SPACE(sizeof(struct ucred))];
		struct iovec ri[3];
		memset(in, 0, sizeof in);
		for (int i = 0; i < 3; i++) {
			ri[i] = (struct iovec){data[i], sizeof data[i]};
			in[i].msg_hdr.msg_iov = &ri[i];
			in[i].msg_hdr.msg_iovlen = 1;
			in[i].msg_hdr.msg_control = rc[i];
			in[i].msg_hdr.msg_controllen = sizeof rc[i];
		}
		N("recvmmsg-credentials", recvmmsg(sv[1], in, 3, MSG_DONTWAIT, 0));
		{
			struct cmsghdr *got = CMSG_FIRSTHDR(&in[0].msg_hdr);
			struct ucred c2 = {0};
			if (got && got->cmsg_type == SCM_CREDENTIALS) memcpy(&c2, CMSG_DATA(got), sizeof c2);
			yes("recvmmsg-sender", c2.pid == getpid() && c2.uid == getuid() && c2.gid == getgid());
		}
		close(sv[0]);
		close(sv[1]);
	}

	/* a socket of the host's, which something else is listening on */
	{
		int cl = dial(argv[2], SOCK_STREAM);
		yes("connect-to-a-host-socket", cl >= 0);
		who("host-socket-peer", cl, 1, argv[2]);
		struct stat s;
		yes("host-socket-is-a-socket", stat(argv[2], &s) == 0 && S_ISSOCK(s.st_mode));
		close(cl);
	}
	{
		/* a socket whose name is more than an address holds: it is reached from the directory that it is in */
		int here = open(".", O_RDONLY);
		if (chdir(argv[3]) < 0) {
			printf("long-directory: %s\n", errname(errno));
		} else {
			int cl = dial("long", SOCK_STREAM);
			printf("connect-by-a-long-path: %s\n", cl >= 0 ? "ok" : errname(errno));
			if (cl >= 0) close(cl);
			cl = dial("long-ro", SOCK_STREAM);
			printf("connect-by-a-long-path-without-write-access: %s\n", cl >= 0 ? "ok" : errname(errno));
			if (cl >= 0) close(cl);
		}
		if (fchdir(here) < 0) return 2;
		close(here);
	}
	{
		/* a socket that is made in a directory that is deeper than an address holds, by a name that is short: the kernel makes it by the name that is relative to the directory */
		int here = open(".", O_RDONLY);
		char deep[64];
		memset(deep, 'd', 40);
		deep[40] = 0;
		int made = 1;
		for (int i = 0; i < 4 && made; i++) made = (mkdir(deep, 0755) == 0 || errno == EEXIST) && chdir(deep) == 0;
		yes("deep-directory", made);
		if (made) {
			int dl = listener("deep", SOCK_STREAM);
			st("deep", "deep");
			who("deep-listener-name", dl, 0, "deep");
			int dc = dial("deep", SOCK_STREAM);
			yes("deep-connect", dc >= 0);
			int da = accept(dl, 0, 0);
			yes("deep-accept", da >= 0);
			who("deep-client-peer", dc, 1, "deep");
			who("deep-accepted-name", da, 0, "deep");
			close(da);
			close(dc);
			close(dl);
		}
		if (fchdir(here) < 0) return 2;
		close(here);
	}
	return 0;
}
