// What does Windows report about a TCP socket whose peer has finished sending (FIN), or has reset it (RST),
// while our own send buffer is full?
//
// For each socket state below, every readiness mechanism is asked over and over for a fixed window. The number of
// returns in that window shows whether an event loop would sleep (0 or 1 returns) or spin (tens of thousands).
//
// Everything runs over loopback with sockets this program makes itself. Output is a plain text table.

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <winternl.h>
#include <mswsock.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WINDOW_MS 400

#ifndef SIO_BASE_HANDLE
#define SIO_BASE_HANDLE 0x48000022
#endif

static double now_ms(void) {
    static LARGE_INTEGER f;
    LARGE_INTEGER t;
    if (f.QuadPart == 0) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart * 1000.0 / (double)f.QuadPart;
}

static void die(const char *what) {
    printf("FATAL %s: WSA %d, Win32 %lu\n", what, WSAGetLastError(), GetLastError());
    fflush(stdout);
    exit(1);
}

static const char *err_name(int e) {
    static char other[32];
    switch (e) {
        case 0: return "0";
        case WSAEWOULDBLOCK: return "WSAEWOULDBLOCK";
        case WSAECONNRESET: return "WSAECONNRESET";
        case WSAECONNABORTED: return "WSAECONNABORTED";
        case WSAECONNREFUSED: return "WSAECONNREFUSED";
        case WSAESHUTDOWN: return "WSAESHUTDOWN";
        case WSAENOTCONN: return "WSAENOTCONN";
        case WSAENOTSOCK: return "WSAENOTSOCK";
        case WSAEINVAL: return "WSAEINVAL";
        default: snprintf(other, sizeof other, "%d", e); return other;
    }
}

static const char *poll_names(SHORT r, char *b, size_t n) {
    b[0] = 0;
#define ADD(flag, name) if (r & (flag)) { if (b[0]) strncat(b, "|", n - strlen(b) - 1); strncat(b, name, n - strlen(b) - 1); }
    ADD(POLLRDNORM, "RDNORM") ADD(POLLRDBAND, "RDBAND") ADD(POLLWRNORM, "WRNORM")
    ADD(POLLERR, "ERR") ADD(POLLHUP, "HUP") ADD(POLLNVAL, "NVAL")
#undef ADD
    if (!b[0]) strncpy(b, "none", n);
    return b;
}

// ---- AFD_POLL: the interface underneath select and WSAPoll. Each condition is asked for by name.

#define AFD_RECEIVE 0x0001
#define AFD_SEND 0x0004
#define AFD_DISCONNECT 0x0008
#define AFD_ABORT 0x0010
#define AFD_LOCAL_CLOSE 0x0020
#define AFD_CONNECT_FAIL 0x0100
#define PROBE_IOCTL_AFD_POLL 0x00012024

typedef struct { HANDLE handle; ULONG events; NTSTATUS status; } probe_afd_handle;
typedef struct { LARGE_INTEGER timeout; ULONG count; ULONG exclusive; probe_afd_handle handles[1]; } probe_afd_info;

static HANDLE g_afd;
static HANDLE g_afd_event;

static void afd_open(void) {
    static wchar_t name[] = L"\\Device\\Afd\\HalfCloseProbe";
    UNICODE_STRING u = {(USHORT)(sizeof name - sizeof(wchar_t)), (USHORT)sizeof name, name};
    OBJECT_ATTRIBUTES a;
    IO_STATUS_BLOCK iosb;
    memset(&a, 0, sizeof a);
    a.Length = sizeof a;
    a.ObjectName = &u;
    NTSTATUS st = NtCreateFile(&g_afd, SYNCHRONIZE, &a, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0);
    if (st != 0) { printf("AFD device could not be opened: status 0x%08lx\n", (unsigned long)st); g_afd = NULL; return; }
    g_afd_event = CreateEventW(NULL, TRUE, FALSE, NULL);
}

static const char *afd_names(ULONG r, char *b, size_t n) {
    b[0] = 0;
#define ADD(flag, name) if (r & (flag)) { if (b[0]) strncat(b, "|", n - strlen(b) - 1); strncat(b, name, n - strlen(b) - 1); }
    ADD(AFD_RECEIVE, "RECEIVE") ADD(AFD_SEND, "SEND") ADD(AFD_DISCONNECT, "DISCONNECT") ADD(AFD_ABORT, "ABORT")
    ADD(AFD_LOCAL_CLOSE, "LOCAL_CLOSE") ADD(AFD_CONNECT_FAIL, "CONNECT_FAIL")
#undef ADD
    if (!b[0]) strncpy(b, "none", n);
    return b;
}

// Returns 1 when something was reported (events in *out), 0 when the time ran out, -1 on failure.
static int afd_poll(SOCKET s, ULONG events, DWORD ms, ULONG *out) {
    SOCKET base = s;
    DWORD got = 0;
    WSAIoctl(s, SIO_BASE_HANDLE, NULL, 0, &base, sizeof base, &got, NULL, NULL);
    probe_afd_info in, res;
    memset(&in, 0, sizeof in);
    in.timeout.QuadPart = INT64_MAX;
    in.count = 1;
    in.handles[0].handle = (HANDLE)base;
    in.handles[0].events = events;
    res = in;
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof iosb);
    ResetEvent(g_afd_event);
    NTSTATUS st = NtDeviceIoControlFile(g_afd, g_afd_event, NULL, NULL, &iosb, PROBE_IOCTL_AFD_POLL, &in, sizeof in, &res, sizeof res);
    if (st == 0x00000103L) {  // STATUS_PENDING
        if (WaitForSingleObject(g_afd_event, ms) == WAIT_TIMEOUT) {
            CancelIo(g_afd);
            WaitForSingleObject(g_afd_event, INFINITE);
            *out = 0;
            return 0;
        }
        st = iosb.Status;
    }
    if (st != 0) { *out = (ULONG)st; return -1; }
    *out = res.count ? res.handles[0].events : 0;
    return res.count ? 1 : 0;
}

// ---- Sockets

static void nonblocking(SOCKET s) { u_long on = 1; if (ioctlsocket(s, FIONBIO, &on)) die("FIONBIO"); }

static void make_pair(SOCKET *server, SOCKET *client) {
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    int n = sizeof a, small_buf = 4096;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (l == INVALID_SOCKET || bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 1)) die("listen");
    if (getsockname(l, (struct sockaddr *)&a, &n)) die("getsockname");
    *client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    setsockopt(*client, SOL_SOCKET, SO_RCVBUF, (const char *)&small_buf, sizeof small_buf);
    if (connect(*client, (struct sockaddr *)&a, sizeof a)) die("connect");
    *server = accept(l, NULL, NULL);
    if (*server == INVALID_SOCKET) die("accept");
    setsockopt(*server, SOL_SOCKET, SO_SNDBUF, (const char *)&small_buf, sizeof small_buf);
    nonblocking(*server);
    nonblocking(*client);
    closesocket(l);
}

// Writes until the socket refuses, and keeps trying for a while, so the refusal is lasting.
static long long fill(SOCKET s) {
    static char junk[16384];
    long long total = 0;
    int quiet = 0;
    while (quiet < 5) {
        int r = send(s, junk, sizeof junk, 0);
        if (r > 0) { total += r; quiet = 0; continue; }
        if (WSAGetLastError() != WSAEWOULDBLOCK) { printf("  (send stopped with %s after %lld bytes)\n", err_name(WSAGetLastError()), total); break; }
        quiet++;
        Sleep(50);
    }
    return total;
}

static void drain(SOCKET s) {
    static char sink[65536];
    double end = now_ms() + 300;
    while (now_ms() < end) if (recv(s, sink, sizeof sink, 0) <= 0) Sleep(5);
}

static void reset_close(SOCKET s) {
    struct linger lg = {1, 0};
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof lg);
    closesocket(s);
}

static void expect_eof(SOCKET s) {
    char c;
    double end = now_ms() + 2000;
    while (now_ms() < end) {
        int r = recv(s, &c, 1, 0);
        if (r == 0) return;
        if (r < 0 && WSAGetLastError() != WSAEWOULDBLOCK) { printf("  (recv while waiting for the end: %s)\n", err_name(WSAGetLastError())); return; }
        Sleep(5);
    }
    printf("  (the end never arrived)\n");
}

// ---- Measurements

static void ask_wsapoll(SOCKET s, SHORT events, const char *label) {
    long returns = 0, timeouts = 0;
    SHORT first = 0, seen = 0;
    int bad = 0;
    double end = now_ms() + WINDOW_MS;
    for (double t = now_ms(); t < end; t = now_ms()) {
        WSAPOLLFD p = {s, events, 0};
        int r = WSAPoll(&p, 1, (INT)(end - t) + 1);
        if (r == SOCKET_ERROR) { bad = WSAGetLastError(); break; }
        if (r == 0) { timeouts++; continue; }
        if (!returns) first = p.revents;
        seen |= p.revents;
        returns++;
    }
    char a[64], b[64];
    printf("  WSAPoll  events=%-14s returns=%-8ld first=%-16s all=%-16s%s%s\n", label, returns, poll_names(first, a, sizeof a),
           poll_names(seen, b, sizeof b), bad ? " error=" : "", bad ? err_name(bad) : "");
}

static void ask_select(SOCKET s, int which, const char *label) {
    long returns = 0;
    int bad = 0;
    double end = now_ms() + WINDOW_MS;
    for (double t = now_ms(); t < end; t = now_ms()) {
        fd_set set;
        FD_ZERO(&set);
        FD_SET(s, &set);
        struct timeval tv = {0, (long)((end - t) * 1000) + 1000};
        int r = select(0, which == 0 ? &set : NULL, which == 1 ? &set : NULL, which == 2 ? &set : NULL, &tv);
        if (r == SOCKET_ERROR) { bad = WSAGetLastError(); break; }
        if (r > 0) returns++;
    }
    printf("  select   %-21s returns=%-8ld%s%s\n", label, returns, bad ? " error=" : "", bad ? err_name(bad) : "");
}

static void ask_event_select(SOCKET s) {
    WSAEVENT ev = WSACreateEvent();
    if (WSAEventSelect(s, ev, FD_READ | FD_WRITE | FD_CLOSE)) { printf("  WSAEventSelect failed: %s\n", err_name(WSAGetLastError())); WSACloseEvent(ev); return; }
    long returns = 0;
    double end = now_ms() + WINDOW_MS;
    char line[256] = "";
    for (double t = now_ms(); t < end; t = now_ms()) {
        if (WSAWaitForMultipleEvents(1, &ev, FALSE, (DWORD)(end - t) + 1, FALSE) != WSA_WAIT_EVENT_0) break;
        WSANETWORKEVENTS ne;
        if (WSAEnumNetworkEvents(s, ev, &ne)) { printf("  WSAEnumNetworkEvents: %s\n", err_name(WSAGetLastError())); break; }
        if (returns++ < 3) {
            char one[96];
            snprintf(one, sizeof one, "[%s%s%s%s%s] ", ne.lNetworkEvents & FD_READ ? "READ " : "", ne.lNetworkEvents & FD_WRITE ? "WRITE " : "",
                     ne.lNetworkEvents & FD_CLOSE ? "CLOSE code=" : "", ne.lNetworkEvents & FD_CLOSE ? err_name(ne.iErrorCode[FD_CLOSE_BIT]) : "",
                     ne.lNetworkEvents ? "" : "nothing");
            strncat(line, one, sizeof line - strlen(line) - 1);
        }
    }
    printf("  WSAEventSelect READ|WRITE|CLOSE returns=%-6ld %s\n", returns, line);
    WSAEventSelect(s, NULL, 0);
    WSACloseEvent(ev);
    nonblocking(s);
}

static void ask_afd(SOCKET s, ULONG events, const char *label) {
    if (!g_afd) return;
    long returns = 0;
    ULONG first = 0, seen = 0, out = 0;
    int bad = 0;
    double end = now_ms() + WINDOW_MS;
    for (double t = now_ms(); t < end; t = now_ms()) {
        int r = afd_poll(s, events, (DWORD)(end - t) + 1, &out);
        if (r < 0) { bad = 1; break; }
        if (r == 0) break;
        if (!returns) first = out;
        seen |= out;
        returns++;
    }
    char a[96], b[96];
    printf("  AFD_POLL %-30s returns=%-8ld first=%-24s all=%s", label, returns, afd_names(first, a, sizeof a), afd_names(seen, b, sizeof b));
    if (bad) printf(" status=0x%08lx", (unsigned long)out);
    printf("\n");
}

static void ask_socket_itself(SOCKET s) {
    char c;
    int r = recv(s, &c, 1, MSG_PEEK);
    int re = r < 0 ? WSAGetLastError() : 0;
    int so = 0, n = sizeof so;
    getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so, &n);
    DWORD version = 0, got = 0;
    TCP_INFO_v0 info;
    memset(&info, 0, sizeof info);
    int ti = WSAIoctl(s, SIO_TCP_INFO, &version, sizeof version, &info, sizeof info, &got, NULL, NULL);
    printf("  the socket itself: recv(PEEK)=%d %s, SO_ERROR=%s, ", r, r < 0 ? err_name(re) : "", err_name(so));
    if (ti) printf("SIO_TCP_INFO failed: %s\n", err_name(WSAGetLastError()));
    else printf("TCP state=%d (4 established, 7 close-wait, 0 closed)\n", (int)info.State);
}

static void measure(SOCKET s) {
    ask_wsapoll(s, POLLWRNORM, "WRNORM");
    ask_wsapoll(s, POLLRDNORM | POLLWRNORM, "RDNORM|WRNORM");
    ask_wsapoll(s, POLLRDNORM, "RDNORM");
    ask_wsapoll(s, 0, "0");
    ask_select(s, 0, "readable");
    ask_select(s, 1, "writable");
    ask_select(s, 2, "exceptional");
    ask_afd(s, AFD_SEND | AFD_ABORT | AFD_CONNECT_FAIL, "SEND|ABORT|CONNECT_FAIL");
    ask_afd(s, AFD_ABORT | AFD_CONNECT_FAIL, "ABORT|CONNECT_FAIL");
    ask_afd(s, AFD_RECEIVE | AFD_SEND | AFD_DISCONNECT | AFD_ABORT | AFD_CONNECT_FAIL, "RECEIVE|SEND|DISCONNECT|...");
    ask_event_select(s);
    ask_socket_itself(s);
    fflush(stdout);
}

// Does a waiting poll notice a reset that arrives while it waits, with the FIN already read and the buffer full?
typedef struct { SOCKET client; DWORD delay; int how; } later;
static DWORD WINAPI act_later(LPVOID p) {
    later *l = (later *)p;
    Sleep(l->delay);
    if (l->how == 0) reset_close(l->client); else drain(l->client);
    return 0;
}

static void waiting_afd(const char *title, int how) {
    SOCKET s, c;
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    fill(s);
    later l = {c, 200, how};
    HANDLE t = CreateThread(NULL, 0, act_later, &l, 0, NULL);
    double start = now_ms();
    ULONG out = 0;
    char a[96];
    int r = g_afd ? afd_poll(s, AFD_SEND | AFD_ABORT | AFD_CONNECT_FAIL, 3000, &out) : -1;
    printf("  %s: AFD_POLL SEND|ABORT|CONNECT_FAIL returned %d after %.0f ms with %s\n", title, r, now_ms() - start, afd_names(out, a, sizeof a));
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    ask_socket_itself(s);
    closesocket(s);
    if (how) closesocket(c);
}

// The same half-closed socket, waited on in other ways. full: our send buffer is full. how: 0 reset, 1 the peer reads.
static void other_waits(const char *title, int full, int how, int unread) {
    SOCKET s, c;
    char a[96];
    ULONG out = 0;

    if (!full && how == 0 && g_afd) {
        make_pair(&s, &c);
        shutdown(c, SD_SEND);
        expect_eof(s);
        if (unread) send(s, "0123456789", unread, 0);
        later l = {c, 200, how};
        HANDLE t = CreateThread(NULL, 0, act_later, &l, 0, NULL);
        double start = now_ms();
        int r = afd_poll(s, AFD_ABORT | AFD_CONNECT_FAIL, 1500, &out);
        printf("  %s: AFD_POLL ABORT|CONNECT_FAIL returned %d after %.0f ms with %s\n", title, r, now_ms() - start, afd_names(out, a, sizeof a));
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
        ask_socket_itself(s);
        closesocket(s);
    }

    if (full) {
        make_pair(&s, &c);
        shutdown(c, SD_SEND);
        expect_eof(s);
        fill(s);
        later l = {c, 200, how};
        HANDLE t = CreateThread(NULL, 0, act_later, &l, 0, NULL);
        double start = now_ms();
        fd_set w;
        FD_ZERO(&w);
        FD_SET(s, &w);
        struct timeval tv = {1, 500000};
        int r = select(0, NULL, &w, NULL, &tv);
        printf("  %s: select, write set only, returned %d after %.0f ms\n", title, r, now_ms() - start);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
        closesocket(s);
        if (how) closesocket(c);
    }

    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    if (full) fill(s);
    if (unread) send(s, "0123456789", unread, 0);
    WSAEVENT ev = WSACreateEvent();
    WSANETWORKEVENTS ne;
    WSAEventSelect(s, ev, FD_READ | FD_WRITE | FD_CLOSE);
    Sleep(50);
    WSAEnumNetworkEvents(s, ev, &ne);
    printf("  %s: WSAEventSelect first reported%s%s%s%s", title, ne.lNetworkEvents & FD_READ ? " READ" : "", ne.lNetworkEvents & FD_WRITE ? " WRITE" : "",
           ne.lNetworkEvents & FD_CLOSE ? " CLOSE code=" : "", ne.lNetworkEvents & FD_CLOSE ? err_name(ne.iErrorCode[FD_CLOSE_BIT]) : "");
    later l = {c, 200, how};
    HANDLE t = CreateThread(NULL, 0, act_later, &l, 0, NULL);
    double start = now_ms();
    DWORD got = WSAWaitForMultipleEvents(1, &ev, FALSE, 1500, FALSE);
    double waited = now_ms() - start;
    memset(&ne, 0, sizeof ne);
    if (got == WSA_WAIT_EVENT_0) WSAEnumNetworkEvents(s, ev, &ne);
    printf(", then %s after %.0f ms:%s%s%s%s\n", got == WSA_WAIT_EVENT_0 ? "woke" : "slept on, giving up", waited, ne.lNetworkEvents & FD_READ ? " READ" : "",
           ne.lNetworkEvents & FD_WRITE ? " WRITE" : "", ne.lNetworkEvents & FD_CLOSE ? " CLOSE code=" : "", ne.lNetworkEvents & FD_CLOSE ? err_name(ne.iErrorCode[FD_CLOSE_BIT]) : "");
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    WSAEventSelect(s, NULL, 0);
    WSACloseEvent(ev);
    ask_socket_itself(s);
    closesocket(s);
    if (how) closesocket(c);
}

static void state(const char *title) { printf("\n== %s\n", title); }

static void parked_values(void) {
    state("A descriptor that is not a socket: what does WSAPoll do with a high-bit-flipped or negative fd? (400 ms timeout)");
    SOCKET s, c;
    make_pair(&s, &c);
    SOCKET flipped = s ^ ((SOCKET)1 << (sizeof(SOCKET) * 8 - 1));
    struct { const char *name; SOCKET a; SOCKET b; int n; } v[] = {
        {"flipped alone", flipped, 0, 1}, {"~0 alone", INVALID_SOCKET, 0, 1},
        {"idle socket, flipped", s, flipped, 2}, {"idle socket, ~0", s, INVALID_SOCKET, 2},
    };
    for (int i = 0; i < 4; i++) {
        WSAPOLLFD p[2] = {{v[i].a, i < 2 ? 0 : POLLRDNORM, 0}, {v[i].b, 0, 0}};
        double t = now_ms();
        int r = WSAPoll(p, v[i].n, WINDOW_MS);
        int e = r == SOCKET_ERROR ? WSAGetLastError() : 0;
        char a[64], b[64];
        printf("  %-22s result=%d error=%s after %.0f ms, revents=%s", v[i].name, r, err_name(e), now_ms() - t, poll_names(p[0].revents, a, sizeof a));
        if (v[i].n == 2) printf(" / %s", poll_names(p[1].revents, b, sizeof b));
        printf("\n");
    }
    closesocket(s);
    closesocket(c);
}

static void refused_connect(void) {
    state("A pending connect() that is refused: does WSAPoll ever report HUP without ERR?");
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    int n = sizeof a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l, (struct sockaddr *)&a, sizeof a);
    getsockname(l, (struct sockaddr *)&a, &n);
    closesocket(l);  // nothing listens on this port now
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    nonblocking(s);
    int r = connect(s, (struct sockaddr *)&a, sizeof a);
    printf("  connect: %d %s\n", r, r ? err_name(WSAGetLastError()) : "");
    double start = now_ms();
    SHORT last = -1;
    long returns = 0;
    while (now_ms() - start < 5000) {
        WSAPOLLFD p = {s, POLLWRNORM, 0};
        r = WSAPoll(&p, 1, 100);
        if (r > 0) returns++;
        if (r > 0 && p.revents != last) {
            char b[64];
            printf("  after %.0f ms: %s\n", now_ms() - start, poll_names(p.revents, b, sizeof b));
            last = p.revents;
        }
        if (r > 0 && (p.revents & POLLERR)) break;
        if (r > 0) Sleep(20);
    }
    printf("  returns=%ld\n", returns);
    ask_socket_itself(s);
    closesocket(s);
}

int main(void) {
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) die("WSAStartup");
    setvbuf(stdout, NULL, _IONBF, 0);
    OSVERSIONINFOW v;
    memset(&v, 0, sizeof v);
    v.dwOSVersionInfoSize = sizeof v;
    typedef LONG(WINAPI * get_version)(OSVERSIONINFOW *);
    get_version gv = (get_version)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    if (gv) gv(&v);
    printf("Windows build %lu. Each line: how often the call returned within %d ms.\n", v.dwBuildNumber, WINDOW_MS);
    afd_open();

    SOCKET s, c;

    state("1. Both sides open, our send buffer full (what sleeping looks like)");
    make_pair(&s, &c);
    printf("  written before it refused: %lld bytes\n", fill(s));
    measure(s);
    closesocket(s); closesocket(c);

    state("2. Peer sent FIN and we read it, nothing to write (idle)");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    measure(s);
    closesocket(s); closesocket(c);

    state("3. Peer sent FIN and we read it, our send buffer full (the case in question)");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    printf("  written before it refused: %lld bytes\n", fill(s));
    measure(s);
    closesocket(s); closesocket(c);

    state("4. Peer sent FIN, not read yet, our send buffer full");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    Sleep(100);
    fill(s);
    measure(s);
    closesocket(s); closesocket(c);

    state("5. Peer reset the connection without a FIN, our send buffer full");
    make_pair(&s, &c);
    fill(s);
    reset_close(c);
    Sleep(100);
    measure(s);
    closesocket(s);

    state("6. Peer sent FIN, we read it, our send buffer full, then the peer reset the connection");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    fill(s);
    reset_close(c);
    Sleep(100);
    measure(s);
    closesocket(s);

    state("7. Peer sent FIN, we read it, our send buffer was full and the peer has read everything");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    fill(s);
    drain(c);
    measure(s);
    closesocket(s); closesocket(c);

    state("8. Peer sent FIN, we read it, and we finished sending too");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    shutdown(s, SD_SEND);
    measure(s);
    closesocket(s); closesocket(c);

    state("9. Waiting while it happens: FIN read, buffer full, and 200 ms later...");
    waiting_afd("the peer resets", 0);
    waiting_afd("the peer reads everything", 1);
    other_waits("the peer resets", 1, 0, 0);
    other_waits("the peer reads everything", 1, 1, 0);

    state("10. Waiting while it happens: FIN read, nothing to write, and 200 ms later the peer resets");
    other_waits("idle, the peer closes with linger 0", 0, 0, 0);
    other_waits("idle, the peer closes with linger 0 and 10 bytes it never read", 0, 0, 10);

    state("11. Afterwards: FIN read, 10 bytes sent that the peer never read, the peer reset; then one write");
    make_pair(&s, &c);
    shutdown(c, SD_SEND);
    expect_eof(s);
    send(s, "0123456789", 10, 0);
    Sleep(100);
    reset_close(c);
    Sleep(200);
    measure(s);
    {
        int sent = send(s, "x", 1, 0);
        int e = sent < 0 ? WSAGetLastError() : 0;
        printf("  one write: send=%d %s\n", sent, sent < 0 ? err_name(e) : "");
        Sleep(50);
    }
    measure(s);
    closesocket(s);

    parked_values();
    refused_connect();

    printf("\ndone\n");
    WSACleanup();
    return 0;
}
