/*
 * leakgen - LAN client for tests/integration/leak.sh. Built statically on the host.
 *
 * Usage: leakgen <stop-file> <max-seconds> <target>...
 *   new:ADDR:PORT          every round: a fresh UDP socket and a fresh TCP connect
 *   mix:ADDR,ADDR,...:PORT every round: one UDP socket that sends to each address in turn
 *   flow:ADDR:PORT         every round: one more UDP packet of the same flow, like a game or a call
 *
 * UDP source ports of new and mix rotate over 64 ports per target, so the core does not collect tens of thousands
 * of sessions. Targets never share a port, except inside one mix list, where that is the point.
 * leakgen ask ADDR PORT TRIES: one flow, a packet of 100 bytes every 300 ms until an answer comes. Prints
 *                         how many packets it took, 0 if there was no answer.
 * leakgen burst ADDR PORT COUNT SIZE: sends COUNT packets of one flow without a pause
 * PORT is separated by the last colon, so IPv6 addresses need no brackets.
 * Prints the number of finished rounds.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void pause_ms(long ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
	nanosleep(&ts, NULL);
}

static socklen_t parse(const char *addr, int port, struct sockaddr_storage *ss)
{
	struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
	struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;

	memset(ss, 0, sizeof(*ss));
	if (inet_pton(AF_INET, addr, &s4->sin_addr) == 1) {
		s4->sin_family = AF_INET;
		s4->sin_port = htons(port);
		return sizeof(*s4);
	}
	if (inet_pton(AF_INET6, addr, &s6->sin6_addr) == 1) {
		s6->sin6_family = AF_INET6;
		s6->sin6_port = htons(port);
		return sizeof(*s6);
	}
	fprintf(stderr, "leakgen: bad address %s\n", addr);
	exit(2);
}

static int udp_socket(int family, int sport)
{
	struct sockaddr_storage ss;
	int one = 1, fd = socket(family, SOCK_DGRAM, 0);
	socklen_t len = parse(family == AF_INET ? "0.0.0.0" : "::", sport, &ss);

	if (fd >= 0) {
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(fd, (struct sockaddr *)&ss, len) != 0) {
			close(fd);
			return -1;
		}
	}
	return fd;
}

static void fresh(const char *addr, int port, int sport)
{
	struct sockaddr_storage ss;
	socklen_t len = parse(addr, port, &ss);
	int fd = udp_socket(ss.ss_family, sport);

	if (fd >= 0) {
		sendto(fd, "x", 1, MSG_DONTWAIT, (struct sockaddr *)&ss, len);
		close(fd);
	}
	fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (fd >= 0) {
		/* Abort instead of FIN so thousands of sockets do not pile up */
		struct linger l = { 1, 0 };
		connect(fd, (struct sockaddr *)&ss, len);
		setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
		close(fd);
	}
}

static void flow(const char *addr, int port, int sport)
{
	struct sockaddr_storage ss;
	socklen_t len = parse(addr, port, &ss);
	int fd = udp_socket(ss.ss_family, sport);

	/* The caller compares packet counts, so a lost send must not go unnoticed */
	if (fd < 0 || sendto(fd, "x", 1, 0, (struct sockaddr *)&ss, len) != 1) {
		perror("leakgen: flow");
		exit(1);
	}
	close(fd);
}

static void mixed(char *list, int port, int sport)
{
	char *save = NULL;
	int fd = -1;

	for (char *a = strtok_r(list, ",", &save); a; a = strtok_r(NULL, ",", &save)) {
		struct sockaddr_storage ss;
		socklen_t len = parse(a, port, &ss);

		if (fd < 0)
			fd = udp_socket(ss.ss_family, sport);
		if (fd >= 0)
			sendto(fd, "x", 1, MSG_DONTWAIT, (struct sockaddr *)&ss, len);
		/* The core must finish routing the first packet before the next one arrives */
		pause_ms(10);
	}
	if (fd >= 0)
		close(fd);
}

/* leakgen echo <port> <address>...: a UDP server that answers when the client has closed its socket. The
 * client then sends an ICMP error to the server, which must not leave the router directly. */
static int echo(int argc, char **argv)
{
	struct pollfd p[16];
	int n = 0;

	for (int i = 3; i < argc && n < 16; i++, n++) {
		struct sockaddr_storage ss;
		socklen_t len = parse(argv[i], atoi(argv[2]), &ss);

		p[n].fd = socket(ss.ss_family, SOCK_DGRAM, 0);
		p[n].events = POLLIN;
		if (p[n].fd < 0 || bind(p[n].fd, (struct sockaddr *)&ss, len) != 0) {
			perror("leakgen: echo");
			return 1;
		}
	}
	while (poll(p, n, -1) > 0) {
		pause_ms(5);
		for (int i = 0; i < n; i++) {
			struct sockaddr_storage from;
			socklen_t len = sizeof(from);
			char b[64];

			while (recvfrom(p[i].fd, b, sizeof(b), MSG_DONTWAIT, (struct sockaddr *)&from, &len) >= 0) {
				sendto(p[i].fd, b, 1, MSG_DONTWAIT, (struct sockaddr *)&from, len);
				len = sizeof(from);
			}
		}
	}
	return 0;
}

static int ask(int argc, char **argv)
{
	int burst = !strcmp(argv[1], "burst"), count = atoi(argv[4]);
	size_t size = (burst && argc > 5) ? (size_t)atoi(argv[5]) : 100;
	struct sockaddr_storage ss;
	socklen_t len = parse(argv[2], atoi(argv[3]), &ss);
	struct pollfd p = { .fd = socket(ss.ss_family, SOCK_DGRAM, 0), .events = POLLIN };
	char b[1400];

	memset(b, 'x', sizeof(b));
	if (p.fd < 0 || size > sizeof(b) || connect(p.fd, (struct sockaddr *)&ss, len) != 0) {
		perror("leakgen: ask");
		return 1;
	}
	for (int i = 1; i <= count; i++) {
		if (send(p.fd, b, size, 0) < 0)
			perror("leakgen: ask");
		if (!burst && poll(&p, 1, 300) > 0 && recv(p.fd, b, sizeof(b), 0) > 0) {
			printf("%d\n", i);
			return 0;
		}
	}
	printf("0\n");
	return burst ? 0 : 1;
}

int main(int argc, char **argv)
{
	time_t end;
	long rounds = 0;
	/* Leave headroom under fw4's SYN limit for concurrent application probes. */
	const char *delay = getenv("LEAKGEN_INTERVAL_MS");
	long interval = delay ? strtol(delay, NULL, 10) : 10;
	/* Other source ports than an earlier run: new flows instead of its UDP sessions */
	const char *shift = getenv("LEAKGEN_PORT_SHIFT");
	int port_shift = shift ? atoi(shift) : 0;

	if (argc > 3 && !strcmp(argv[1], "echo"))
		return echo(argc, argv);
	if (argc > 4 && (!strcmp(argv[1], "ask") || !strcmp(argv[1], "burst")))
		return ask(argc, argv);
	if (argc < 4) {
		fprintf(stderr, "usage: leakgen <stop-file> <max-seconds> <target>...\n");
		return 2;
	}
	end = time(NULL) + atoi(argv[2]);

	while (time(NULL) < end && access(argv[1], F_OK) != 0) {
		for (int i = 3; i < argc; i++) {
			char buf[512];
			char *port;
			int sport = (strncmp(argv[i], "mix:", 4) ? 20000 : 30000) + port_shift + i * 64 + rounds % 64;

			snprintf(buf, sizeof(buf), "%s", argv[i]);
			port = strrchr(buf, ':');
			if (!port || strlen(buf) < 5)
				return 2;
			*port++ = 0;
			if (!strncmp(buf, "mix:", 4))
				mixed(buf + 4, atoi(port), sport);
			else if (!strncmp(buf, "flow:", 5))
				flow(buf + 5, atoi(port), 40000 + port_shift + i);
			else
				fresh(buf + 4, atoi(port), sport);
		}
		rounds++;
		pause_ms(interval > 0 ? interval : 10);
	}
	printf("%ld\n", rounds);
	return 0;
}
