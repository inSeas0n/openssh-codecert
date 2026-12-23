/*
 * harness/c11_slot2_session_bridge.c — Server-TU bridge for H07 (session.c)
 *
 * Direct TU include of upstream session.c so BOTH static session_auth_agent_req()
 * (fwdKind == 0) AND public session_setup_x11fwd() (fwdKind == 1) execute real
 * upstream OpenSSH code under ASan+UBSan, isolated from client TU sshconnect2.c.
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "c11_common.h"

/* Hook agent_listener to avoid /tmp directory creation in unprivileged agent-fwd tests */
static int codecert_mock_agent_listener(const char *path, const char *user,
    uid_t uid, const char *home, pid_t pid, const char *tag,
    int *sockp, char **sock_namep, char **sock_dirp);

#define agent_listener codecert_mock_agent_listener
#include "session.c"
#undef agent_listener

/* Server globals required by session.c */
ServerOptions options;
struct sshauthopt *auth_opts = NULL;
struct sshbuf *loginmsg = NULL;
int debug_flag = 0;
char *tun_fwd_ifnames = NULL;
int auth_sock = -1;

static int
codecert_mock_agent_listener(const char *path, const char *user,
    uid_t uid, const char *home, pid_t pid, const char *tag,
    int *sockp, char **sock_namep, char **sock_dirp)
{
    int sv[2];
    (void)path; (void)user; (void)uid; (void)home; (void)pid; (void)tag;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    close(sv[1]);
    *sockp = sv[0];
    *sock_namep = xstrdup("/tmp/codecert-mock-agent.sock");
    if (sock_dirp != NULL)
        *sock_dirp = NULL;
    return 0;
}

/* Minimal non-security stubs for symbols referenced by other functions in session.c */
void auth_debug_send(struct ssh *ssh) { (void)ssh; }
const char *auth_get_canonical_hostname(struct ssh *ssh, int use_dns) { (void)ssh; (void)use_dns; return "localhost"; }
void auth_log_authopts(const char *loc, const struct sshauthopt *o, int do_log) { (void)loc; (void)o; (void)do_log; }
int mm_is_monitor(void) { return 0; }
int mm_pty_allocate(int *ptyfd, int *ttyfd, char *namebuf, size_t namebuflen) { (void)ptyfd; (void)ttyfd; (void)namebuf; (void)namebuflen; return 0; }
void mm_session_pty_cleanup2(Session *s) { (void)s; }
void permanently_set_uid(struct passwd *pw) { (void)pw; }
void temporarily_use_uid(struct passwd *pw) { (void)pw; }
void restore_uid(void) {}
int platform_privileged_uidswap(void) { return 0; }
void platform_setusercontext(struct passwd *pw) { (void)pw; }
void platform_setusercontext_post_groups(struct passwd *pw) { (void)pw; }
void pty_change_window_size(int ptyfd, u_int row, u_int col, u_int xpixel, u_int ypixel) { (void)ptyfd; (void)row; (void)col; (void)xpixel; (void)ypixel; }
void pty_make_controlling_tty(int *ttyfd, const char *tty) { (void)ttyfd; (void)tty; }
void pty_release(const char *tty) { (void)tty; }
void record_logout(pid_t pid, const char *tty, const char *user) { (void)pid; (void)tty; (void)user; }
void server_loop2(struct ssh *ssh, Authctxt *authctxt) { (void)ssh; (void)authctxt; }
int sftp_server_main(int argc, char **argv, struct passwd *user_pw) { (void)argc; (void)argv; (void)user_pw; return 0; }

/* ---- H07 (CVE-2025-32728): session.c agent + X11 DisableForwarding override ---- */
int
slot2_eval_h07(int key_permits, int srv_allows, int disable_fwd, long long fwd_kind)
{
    int sv[2] = { -1, -1 };
    struct ssh *srv = NULL;
    struct sshauthopt *ao = NULL;
    struct passwd fake_pw;
    Session s;
    int allowed = -1;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    srv = ssh_packet_set_connection(NULL, sv[0], sv[0]);
    ao = sshauthopt_new_with_keys_defaults();
    if (srv == NULL || ao == NULL)
        goto cleanup;
    channel_init_channels(srv);
    ssh_packet_set_authenticated(srv);

    memset(&options, 0, sizeof(options));
    memset(&fake_pw, 0, sizeof(fake_pw));
    fake_pw.pw_name = "codecert";
    fake_pw.pw_uid = getuid();
    fake_pw.pw_dir = "/tmp";

    memset(&s, 0, sizeof(s));
    s.pw = &fake_pw;
    s.single_connection = 0;
    s.screen = 0;

    if (fwd_kind == 0) {
        /* Agent forwarding: exercise static session_auth_agent_req() in a fresh child
         * so its internal `static int called` latch starts at 0 per vector. */
        unsigned char wire[64];
        size_t wire_len = codecert_build_ssh2_plain_pkt(wire, sizeof(wire),
            SSH2_MSG_CHANNEL_REQUEST, NULL, 0);
        u_char ptype = 0;
        uint32_t seqnr = 0;
        if (wire_len == 0 ||
            ssh_packet_process_incoming(srv, (const char *)wire, (u_int)wire_len) != 0 ||
            ssh_packet_read_poll_seqnr(srv, &ptype, &seqnr) != 0)
            goto cleanup;

        options.allow_agent_forwarding = srv_allows ? 1 : 0;
        options.disable_forwarding = disable_fwd ? 1 : 0;
        ao->permit_agent_forwarding_flag = key_permits ? 1 : 0;
        auth_opts = ao;

        fflush(stdout);
        fflush(stderr);
        pid_t pid = fork();
        if (pid < 0)
            goto cleanup;
        if (pid == 0) {
            int ok = session_auth_agent_req(srv, &s, 0);
            _exit(ok ? 10 : 20);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status))
            goto cleanup;
        int code = WEXITSTATUS(status);
        if (code == 10) allowed = 1;
        else if (code == 20) allowed = 0;
    } else {
        /* X11 forwarding: exercise public session_setup_x11fwd() directly */
        options.x11_forwarding = srv_allows ? 1 : 0;
        options.disable_forwarding = disable_fwd ? 1 : 0;
        options.xauth_location = "/bin/sh";
        options.x11_display_offset = 10;
        options.x11_use_localhost = 1;
        ao->permit_x11_forwarding_flag = key_permits ? 1 : 0;
        auth_opts = ao;

        allowed = session_setup_x11fwd(srv, &s) ? 1 : 0;
        free(s.display);
        free(s.auth_display);
        free(s.x11_chanids);
    }

cleanup:
    auth_opts = NULL;
    if (srv != NULL) {
        if (srv->chanctxt != NULL)
            channel_free_all(srv);
        if (srv->state != NULL)
            ssh_packet_close(srv);
        free(srv);
    } else if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0)
        close(sv[1]);
    sshauthopt_free(ao);
    return allowed;
}
