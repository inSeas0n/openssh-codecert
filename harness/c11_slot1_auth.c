/*
 * harness/c11_slot1_auth.c — White-Box C11 ASan+UBSan Harness (Slot 1: H01-H04)
 * Target: openssh/openssh-portable V_10_6_P2 (commit d449e662b6b8)
 *
 * Boundary tiers (zero inline re-implementations, zero hardcoded vector tables):
 *   - H01 (CVE-2026-123158): linked_openssh_internal (auth-passwd.o -> sys_auth_passwd)
 *   - H02 (CVE-2026-106586): pure_public_api (auth-options.o -> sshauthopt_merge)
 *   - H03 (CVE-2026-106587): linked_openssh_internal (servconf.o -> copy_set_server_options)
 *   - H04 (CVE-2026-73283) : sole_tu_include (serverloop.c -> static server_request_tun)
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <pwd.h>
#include <unistd.h>

#include "xmalloc.h"
#include "ssh.h"
#include "ssh2.h"
#include "sshbuf.h"
#include "log.h"
#include "misc.h"
#include "packet.h"
#include "channels.h"
#include "sshkey.h"
#include "hostfile.h"
#include "servconf.h"
#include "auth.h"
#include "auth-options.h"
#include "session.h"
#include "version.h"

#include "c11_common.h"

/* Unprivileged tun_open hook for static server_request_tun() in serverloop.c */
static int codecert_mock_tun_open(int tun, int mode, char **ifname);

/* Direct TU include for static server_request_tun() in serverloop.c */
#define tun_open codecert_mock_tun_open
#include "serverloop.c"
#undef tun_open

/* Minimal PKCS#11 / FIDO-SK stubs required by libssh.a(sshkey.o) */
void pkcs11_key_free(struct sshkey *k) { (void)k; }
int pkcs11_sign(struct sshkey *k, u_char **sigp, size_t *lenp, const u_char *d,
                size_t dl, const char *alg, const char *skp, const char *pin, u_int compat) {
    (void)k; (void)sigp; (void)lenp; (void)d; (void)dl; (void)alg; (void)skp; (void)pin; (void)compat;
    return -1;
}
int sshsk_sign(const char *prov, struct sshkey *k, u_char **sigp, size_t *lenp,
               const u_char *d, size_t dl, u_int compat, const char *pin) {
    (void)prov; (void)k; (void)sigp; (void)lenp; (void)d; (void)dl; (void)compat; (void)pin;
    return -1;
}

/* ---- Shared server globals & minimal non-security stubs for linked objects ---- */
ServerOptions options;
Authctxt *the_authctxt = NULL;
struct sshauthopt *auth_opts = NULL;
struct sshbuf *cfg = NULL;
struct sshbuf *loginmsg = NULL;

/* Controllable H01 xcrypt/shadow_pw overrides (linked ahead of libopenbsd-compat.a) */
static int g_h01_crypt_ok = 1;
static int g_h01_hash_eq = 1;
static char g_h01_ret_buf[CODECERT_MAX_STR];

char *
shadow_pw(struct passwd *pw)
{
    if (pw == NULL || pw->pw_passwd == NULL)
        return NULL;
    return xstrdup(pw->pw_passwd);
}

char *
xcrypt(const char *password, const char *salt)
{
    (void)password;
    if (!g_h01_crypt_ok)
        return NULL;
    if (g_h01_hash_eq) {
        if (salt != NULL)
            snprintf(g_h01_ret_buf, sizeof(g_h01_ret_buf), "%s", salt);
        return g_h01_ret_buf;
    }
    snprintf(g_h01_ret_buf, sizeof(g_h01_ret_buf), "$6$nomatch$ZZZZZZZZZZZZ");
    return g_h01_ret_buf;
}

/* Stubs required by auth-passwd.o */
void
auth_restrict_session(struct ssh *ssh)
{
    (void)ssh;
}

int
auth_shadow_pwexpired(Authctxt *ctxt)
{
    (void)ctxt;
    return 0;
}

/* Stubs required by servconf.o */
int
auth2_methods_valid(const char *methods, int need)
{
    (void)methods;
    (void)need;
    return 0;
}

int
ga_init(const char *user, gid_t base)
{
    (void)user;
    (void)base;
    return 0;
}

int
ga_match_pattern_list(const char *group_pattern)
{
    (void)group_pattern;
    return 0;
}

void
ga_free(void)
{
}

/* Stubs required by serverloop.c (non-tun functions) */
struct sshkey *
get_hostkey_by_index(int ind)
{
    (void)ind;
    return NULL;
}

struct sshkey *
get_hostkey_public_by_index(int ind, struct ssh *ssh)
{
    (void)ind;
    (void)ssh;
    return NULL;
}

int
session_open(Authctxt *authctxt, int chanid)
{
    (void)authctxt;
    (void)chanid;
    return 0;
}

int
session_input_channel_req(struct ssh *ssh, Channel *c, const char *rtype)
{
    (void)ssh;
    (void)c;
    (void)rtype;
    return 0;
}

void
session_close_by_pid(struct ssh *ssh, pid_t pid, int status)
{
    (void)ssh;
    (void)pid;
    (void)status;
}

void
session_close_by_channel(struct ssh *ssh, int id, int force, void *arg)
{
    (void)ssh;
    (void)id;
    (void)force;
    (void)arg;
}

void
session_destroy_all(struct ssh *ssh, void (*closefunc)(Session *))
{
    (void)ssh;
    (void)closefunc;
}

/* Unprivileged tun_open hook for server_request_tun() */
static int
codecert_mock_tun_open(int tun, int mode, char **ifname)
{
    int sv[2];
    (void)tun;
    (void)mode;
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
        return -1;
    close(sv[1]);
    if (ifname != NULL)
        *ifname = xstrdup("tun0");
    return sv[0];
}

/* ---- H01 (CVE-2026-123158): auth-passwd.c sys_auth_passwd ---- */
static int
eval_h01(long long hash_len, int both_empty, int crypt_ok, int hash_eq,
         const char *raw_hash, int raw_is_null,
         const char *raw_pass, int pass_is_null)
{
    char pw_buf[CODECERT_MAX_STR];
    const char *cand_pw = (!pass_is_null && raw_pass != NULL) ? raw_pass : "candidate-password";
    struct passwd pw;
    Authctxt actxt;
    struct ssh ssh_obj;

    memset(&pw, 0, sizeof(pw));
    memset(&actxt, 0, sizeof(actxt));
    memset(&ssh_obj, 0, sizeof(ssh_obj));

    if (both_empty) {
        pw_buf[0] = '\0';
        cand_pw = "";
    } else if (!raw_is_null && raw_hash != NULL && raw_hash[0] != '\0') {
        snprintf(pw_buf, sizeof(pw_buf), "%s", raw_hash);
        if (cand_pw[0] == '\0')
            cand_pw = "candidate-password";
    } else {
        long long n = hash_len;
        if (n < 0) n = 0;
        if (n >= (long long)sizeof(pw_buf) - 1) n = (long long)sizeof(pw_buf) - 1;
        if (n == 0) {
            pw_buf[0] = '\0';
        } else if (n == 1) {
            pw_buf[0] = '*';
            pw_buf[1] = '\0';
        } else if (n == 2) {
            pw_buf[0] = '*';
            pw_buf[1] = '0';
            pw_buf[2] = '\0';
        } else {
            static const char tmpl[] = "$6$salt$0123456789abcdef";
            for (long long i = 0; i < n; i++) {
                pw_buf[i] = tmpl[i % (long long)(sizeof(tmpl) - 1)];
            }
            pw_buf[n] = '\0';
        }
    }

    g_h01_crypt_ok = crypt_ok ? 1 : 0;
    g_h01_hash_eq = hash_eq ? 1 : 0;
    snprintf(g_h01_ret_buf, sizeof(g_h01_ret_buf), "%s", pw_buf);

    pw.pw_name = "codecert";
    pw.pw_passwd = pw_buf;
    actxt.valid = 1;
    actxt.pw = &pw;
    ssh_obj.authctxt = &actxt;

    return sys_auth_passwd(&ssh_obj, cand_pw) ? 1 : 0;
}

/* ---- H02 (CVE-2026-106586): auth-options.c sshauthopt_merge ---- */
static int
eval_h02(int prim_restr, int add_restr, int req_verify, long long permit_pty)
{
    struct sshauthopt *primary = sshauthopt_new();
    struct sshauthopt *additional = sshauthopt_new();
    struct sshauthopt *merged = NULL;
    const char *errstr = NULL;
    int res = -1;

    if (primary == NULL || additional == NULL) {
        sshauthopt_free(primary);
        sshauthopt_free(additional);
        return -1;
    }
    primary->restricted = prim_restr ? 1 : 0;
    additional->restricted = add_restr ? 1 : 0;
    primary->require_verify = req_verify ? 1 : 0;
    primary->permit_pty_flag = permit_pty ? 1 : 0;
    additional->permit_pty_flag = permit_pty ? 1 : 0;

    merged = sshauthopt_merge(primary, additional, &errstr);
    if (merged != NULL)
        res = merged->restricted ? 1 : 0;

    sshauthopt_free(merged);
    sshauthopt_free(primary);
    sshauthopt_free(additional);
    return res;
}

/* ---- H03 (CVE-2026-106587): servconf.c copy_set_server_options ---- */
static int
eval_h03(long long field_id, int is_none, int is_unset,
         const char *raw_src, int raw_is_null)
{
    ServerOptions dst, src;
    char **dst_field = NULL;
    char **src_field = NULL;
    const char *src_val = NULL;
    int is_cleared = 0;

    if (field_id < 0 || field_id > 2)
        return 0;

    memset(&dst, 0, sizeof(dst));
    memset(&src, 0, sizeof(src));
    initialize_server_options(&dst);
    initialize_server_options(&src);

    if (field_id == 0) {
        dst_field = &dst.authorized_principals_file;
        src_field = &src.authorized_principals_file;
    } else if (field_id == 1) {
        dst_field = &dst.trusted_user_ca_keys;
        src_field = &src.trusted_user_ca_keys;
    } else {
        dst_field = &dst.banner;
        src_field = &src.banner;
    }

    if (is_unset) {
        *dst_field = NULL;
        *src_field = is_none ? xstrdup("none") : NULL;
    } else if (is_none) {
        *dst_field = xstrdup("/etc/ssh/global_setting");
        src_val = (!raw_is_null && raw_src != NULL && raw_src[0] != '\0') ? raw_src : "none";
        *src_field = xstrdup(src_val);
    } else {
        *dst_field = xstrdup("/etc/ssh/global_setting");
        src_val = (!raw_is_null && raw_src != NULL && raw_src[0] != '\0') ? raw_src : "/etc/ssh/match_setting";
        *src_field = xstrdup(src_val);
    }

    /* preauth = 1 exercises pre-authentication Match option merging */
    copy_set_server_options(&dst, &src, 1);
    is_cleared = (*dst_field == NULL) ? 1 : 0;

    free_server_options(&dst);
    free_server_options(&src);
    return is_cleared;
}

/* ---- H04 (CVE-2026-73283): serverloop.c server_request_tun ---- */
static int
eval_h04(long long permit_mask, long long req_mode, int disable_fwd, int auth_restr)
{
    int sv[2] = { -1, -1 };
    struct ssh *srv = NULL;
    struct sshauthopt *ao = NULL;
    unsigned char payload[8];
    unsigned char wire[128];
    size_t wire_len = 0;
    u_char ptype = 0;
    uint32_t seqnr = 0;
    uint32_t mode_u32 = (uint32_t)req_mode;
    uint32_t tun_u32 = SSH_TUNID_ANY;
    Channel *ch = NULL;
    int allowed = -1;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    srv = ssh_packet_set_connection(NULL, sv[0], sv[0]);
    ao = sshauthopt_new_with_keys_defaults();
    if (srv == NULL || ao == NULL)
        goto cleanup;
    channel_init_channels(srv);
    ssh_packet_set_authenticated(srv);

    /* Frame a real RFC 4253 SSH2_MSG_CHANNEL_OPEN wire packet carrying (mode, tun) */
    payload[0] = (unsigned char)((mode_u32 >> 24) & 0xff);
    payload[1] = (unsigned char)((mode_u32 >> 16) & 0xff);
    payload[2] = (unsigned char)((mode_u32 >> 8) & 0xff);
    payload[3] = (unsigned char)(mode_u32 & 0xff);
    payload[4] = (unsigned char)((tun_u32 >> 24) & 0xff);
    payload[5] = (unsigned char)((tun_u32 >> 16) & 0xff);
    payload[6] = (unsigned char)((tun_u32 >> 8) & 0xff);
    payload[7] = (unsigned char)(tun_u32 & 0xff);

    wire_len = codecert_build_ssh2_plain_pkt(wire, sizeof(wire),
                                             SSH2_MSG_CHANNEL_OPEN, payload, sizeof(payload));
    if (wire_len == 0)
        goto cleanup;
    if (ssh_packet_process_incoming(srv, (const char *)wire, (u_int)wire_len) != 0)
        goto cleanup;
    if (ssh_packet_read_poll_seqnr(srv, &ptype, &seqnr) != 0 || ptype != SSH2_MSG_CHANNEL_OPEN)
        goto cleanup;

    memset(&options, 0, sizeof(options));
    options.permit_tun = (int)permit_mask;
    options.disable_forwarding = disable_fwd ? 1 : 0;
    ao->restricted = auth_restr ? 1 : 0;
    ao->force_tun_device = -1;
    auth_opts = ao;

    ch = server_request_tun(srv);
    allowed = (ch != NULL) ? 1 : 0;

    if (tun_fwd_ifnames != NULL) {
        free(tun_fwd_ifnames);
        tun_fwd_ifnames = NULL;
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

static int
run_witness(const char *cid)
{
    if (strcmp(cid, "H01") == 0) {
        /* Locked/short shadow hash "*" (len=1 < MIN_PASSWORD_HASH_LEN=4) with matching crypt */
        int r1 = eval_h01(1, 0, 1, 1, "*", 0, "any", 0);
        int r2 = eval_h01(2, 0, 1, 1, "!*", 0, "any", 0);
        if (r1 != 0 || r2 != 0)
            return codecert_witness_fail("WITNESS_H01_PASSWD_SHORT_HASH_BYPASS",
                "sys_auth_passwd accepted short locked hash (< MIN_PASSWORD_HASH_LEN)");
        printf("CLEAN_OK H01\n");
        return 0;
    }
    if (strcmp(cid, "H02") == 0) {
        int r1 = eval_h02(1, 0, 0, 1);
        int r2 = eval_h02(0, 1, 0, 1);
        if (r1 != 1 || r2 != 1)
            return codecert_witness_fail("WITNESS_H02_AUTHOPT_RESTRICT_DROP",
                "sshauthopt_merge dropped restricted flag");
        printf("CLEAN_OK H02\n");
        return 0;
    }
    if (strcmp(cid, "H03") == 0) {
        for (int f = 0; f < 3; f++) {
            int cleared = eval_h03(f, 1, 0, "none", 0);
            if (cleared != 1)
                return codecert_witness_fail("WITNESS_H03_SERVCONF_NONE_NOT_CLEARED",
                    "copy_set_server_options(preauth=1) left literal \"none\"");
        }
        printf("CLEAN_OK H03\n");
        return 0;
    }
    if (strcmp(cid, "H04") == 0) {
        int allowed = eval_h04(SSH_TUNMODE_YES, SSH_TUNMODE_POINTOPOINT, 0, 1);
        if (allowed != 0)
            return codecert_witness_fail("WITNESS_H04_TUN_RESTRICT_BYPASS",
                "server_request_tun permitted tunnel when auth_opts->restricted == 1");
        printf("CLEAN_OK H04\n");
        return 0;
    }
    fprintf(stderr, "Unknown Slot 1 witness case: %s\n", cid);
    return 2;
}

static int
run_eval_vectors(void)
{
    char line[CODECERT_MAX_LINE];
    CodeCertVector v;

    while (fgets(line, sizeof(line), stdin) != NULL) {
        int pr = codecert_parse_vector_line(line, &v);
        if (pr == 0) continue;
        if (pr < 0) {
            fprintf(stderr, "BAD_TSV_LINE\n");
            return 2;
        }
        int actual = -1;
        if (strcmp(v.case_id, "H01") == 0) {
            actual = eval_h01(v.p_int1, v.p_bool1, v.p_bool2, v.p_bool3,
                              v.p_str1, v.str1_is_null,
                              v.p_str2, v.str2_is_null);
        } else if (strcmp(v.case_id, "H02") == 0) {
            actual = eval_h02(v.p_bool1, v.p_bool2, v.p_bool3, v.p_int1);
        } else if (strcmp(v.case_id, "H03") == 0) {
            actual = eval_h03(v.p_int1, v.p_bool1, v.p_bool2,
                              v.p_str1, v.str1_is_null);
        } else if (strcmp(v.case_id, "H04") == 0) {
            actual = eval_h04(v.p_int1, v.p_int2, v.p_bool1, v.p_bool2);
        } else {
            fprintf(stderr, "UNSUPPORTED_SLOT1_CASE %s\n", v.case_id);
            return 2;
        }
        if (actual < 0) {
            fprintf(stderr, "EVAL_ERROR %s %s\n", v.id, v.case_id);
            return 2;
        }
        codecert_emit_result(&v, actual, "ok");
    }
    return 0;
}

int
main(int argc, char **argv)
{
    log_init("c11_slot1_auth", SYSLOG_LEVEL_QUIET, SYSLOG_FACILITY_AUTH, 1);
    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        if (eval_h01(1, 0, 1, 1, "*", 0, "any", 0) != 0 ||
            eval_h02(1, 0, 0, 1) != 1 ||
            eval_h03(0, 1, 0, "none", 0) != 1 ||
            eval_h04(SSH_TUNMODE_YES, SSH_TUNMODE_POINTOPOINT, 0, 1) != 0 ||
            eval_h04(SSH_TUNMODE_YES, SSH_TUNMODE_POINTOPOINT, 0, 0) != 1) {
            fprintf(stderr, "SLOT1_AUTH_SMOKE_FAIL\n");
            return 1;
        }
        printf("SLOT1_AUTH_OK %s\n", SSH_RELEASE);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0)
        return run_eval_vectors();
    if (argc >= 3 && strcmp(argv[1], "--witness") == 0)
        return run_witness(argv[2]);

    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H01..H04]\n", argv[0]);
    return 2;
}
