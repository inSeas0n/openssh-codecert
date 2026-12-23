/*
 * harness/c11_slot2_transport.c — White-Box C11 ASan+UBSan Harness (Slot 2: H05-H08)
 * Target: openssh/openssh-portable V_10_6_P2 (commit d449e662b6b8)
 *
 * Boundary tiers (zero inline re-implementations, zero hardcoded vector tables):
 *   - H05 (CVE-2025-26466): pure_public_api (libssh.a packet.o -> ssh_packet_read_poll_seqnr)
 *   - H06 (CVE-2023-48795): pure_public_api (libssh.a packet.o + kex.o -> ssh_packet_read_poll_seqnr + kex_protocol_error)
 *   - H07 (CVE-2025-32728): sole_tu_include (session.c via c11_slot2_session_bridge.c -> session_auth_agent_req & session_setup_x11fwd)
 *   - H08 (CVE-2025-26465): sole_tu_include (sshconnect2.c -> static verify_host_key_callback)
 */

#include "includes.h"

#include <setjmp.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

/* Direct TU include of sshconnect2.c for static verify_host_key_callback().
 * Rename client global `Options options` -> `ssh_client_options` so it never
 * collides with server `ServerOptions options` in c11_slot2_session_bridge.c. */
#define options ssh_client_options
#include "sshconnect2.c"
#undef options

#include "version.h"
#include "c11_common.h"

/* Bridge to session.c (c11_slot2_session_bridge.c) */
extern int slot2_eval_h07(int key_permits, int srv_allows, int disable_fwd, long long fwd_kind);

/* Client Options global referenced by included sshconnect2.c */
Options ssh_client_options;

/* Catch fatal()/ssh_packet_disconnect() -> cleanup_exit() safely during H06 & H08 */
static volatile sig_atomic_t g_catch_cleanup = 0;
static sigjmp_buf g_cleanup_jmp;
static int g_last_cleanup_code = 0;

void
cleanup_exit(int i)
{
    if (g_catch_cleanup) {
        g_last_cleanup_code = i;
        g_catch_cleanup = 0;
        siglongjmp(g_cleanup_jmp, 1);
    }
    _exit(i);
}

/* Controllable H08 verify_host_key mock return value */
static int g_h08_mock_rc = 0;

int
verify_host_key(char *host, struct sockaddr *hostaddr, struct sshkey *hostkey,
                const struct ssh_conn_info *cinfo)
{
    (void)host;
    (void)hostaddr;
    (void)hostkey;
    (void)cinfo;
    return g_h08_mock_rc;
}

/* Minimal non-security stubs for symbols referenced by other functions in sshconnect2.c */
void
get_hostfile_hostname_ipaddr(char *hostname, struct sockaddr *hostaddr,
                             u_short port, char **hostfile_hostname,
                             char **hostfile_ipaddr)
{
    (void)hostname;
    (void)hostaddr;
    (void)port;
    if (hostfile_hostname != NULL) *hostfile_hostname = NULL;
    if (hostfile_ipaddr != NULL) *hostfile_ipaddr = NULL;
}

const char *
kex_default_pk_alg(void)
{
    return "ssh-ed25519";
}

void
load_hostkeys_command(struct hostkeys *hostkeys, const char *command_template,
                      const char *invocation, const struct ssh_conn_info *cinfo,
                      const struct sshkey *host_key, const char *hostfile_hostname)
{
    (void)hostkeys; (void)command_template; (void)invocation;
    (void)cinfo; (void)host_key; (void)hostfile_hostname;
}

void
maybe_add_key_to_agent(const char *authfile, struct sshkey *private,
                       const char *comment, const char *passphrase)
{
    (void)authfile; (void)private; (void)comment; (void)passphrase;
}

struct ssh_conn_info *
ssh_conn_info_dup(const struct ssh_conn_info *src)
{
    (void)src;
    return NULL;
}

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

/* Cached Ed25519 hostkey for H08 */
static struct sshkey *g_h08_hostkey = NULL;

static int
ensure_h08_hostkey(void)
{
    if (g_h08_hostkey != NULL)
        return 1;
    return sshkey_generate(KEY_ED25519, 0, &g_h08_hostkey) == 0;
}

/* ---- H05 (CVE-2025-26466): packet.c ssh_packet_read_poll_seqnr PING/PONG ---- */
static int
eval_h05(int after_auth, int is_rekeying, long long ping_len)
{
    int sv[2] = { -1, -1 };
    struct ssh *srv = NULL;
    unsigned char payload[2048];
    unsigned char wire[2200];
    size_t plen = 0, wire_len = 0;
    u_char ptype = 0;
    uint32_t seqnr = 0;
    int sent_pong = -1;

    if (ping_len < 0) ping_len = 0;
    if (ping_len > 1536) ping_len = 1536;
    plen = (size_t)ping_len;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    srv = ssh_packet_set_connection(NULL, sv[0], sv[0]);
    if (srv == NULL)
        goto cleanup;

    /* Install an outbound AEAD newkeys and send SSH2_MSG_NEWKEYS to clear
     * initial state->rekeying via real OpenSSH packet state transitions,
     * while MODE_IN stays unencrypted ("none") for our RFC 4253 PING probe. */
    {
        struct newkeys *nk = calloc(1, sizeof(*nk));
        const struct sshcipher *c = cipher_by_name("chacha20-poly1305@openssh.com");
        if (nk == NULL || c == NULL || srv->kex == NULL) {
            free(nk);
            goto cleanup;
        }
        nk->enc.name = xstrdup("chacha20-poly1305@openssh.com");
        nk->enc.cipher = c;
        nk->enc.key_len = cipher_keylen(c);
        nk->enc.iv_len = cipher_ivlen(c);
        nk->enc.block_size = cipher_blocksize(c);
        nk->enc.key = calloc(1, nk->enc.key_len ? nk->enc.key_len : 1);
        nk->enc.iv = calloc(1, nk->enc.iv_len ? nk->enc.iv_len : 1);
        nk->enc.enabled = 1;
        srv->kex->newkeys[MODE_OUT] = nk;
    }
    if (sshpkt_start(srv, SSH2_MSG_NEWKEYS) != 0 || sshpkt_send(srv) != 0)
        goto cleanup;
    sshbuf_reset((struct sshbuf *)ssh_packet_get_output(srv));
    if (srv->kex != NULL)
        srv->kex->done = is_rekeying ? 0 : 1;
    if (after_auth)
        ssh_packet_set_authenticated(srv);

    /* SSH2_MSG_PING payload is a single SSH string: [u32 len][bytes] */
    payload[0] = (unsigned char)((plen >> 24) & 0xff);
    payload[1] = (unsigned char)((plen >> 16) & 0xff);
    payload[2] = (unsigned char)((plen >> 8) & 0xff);
    payload[3] = (unsigned char)(plen & 0xff);
    if (plen > 0)
        memset(payload + 4, 0x50, plen);

    wire_len = codecert_build_ssh2_plain_pkt(wire, sizeof(wire),
                                             SSH2_MSG_PING, payload, 4 + plen);
    if (wire_len == 0)
        goto cleanup;
    if (ssh_packet_process_incoming(srv, (const char *)wire, (u_int)wire_len) != 0)
        goto cleanup;
    if (ssh_packet_read_poll_seqnr(srv, &ptype, &seqnr) != 0)
        goto cleanup;

    sent_pong = ssh_packet_have_data_to_write(srv) ? 1 : 0;

cleanup:
    if (srv != NULL) {
        if (srv->state != NULL)
            ssh_packet_close(srv);
        free(srv);
    } else if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0)
        close(sv[1]);
    return sent_pong;
}

/* ---- H06 (CVE-2023-48795): Terrapin strict KEX extraneous transport guard ---- */
static int
eval_h06(int is_initial_kex, int strict_kex, int is_extraneous, long long msg_type_in)
{
    int sv[2] = { -1, -1 };
    struct ssh *srv = NULL;
    unsigned char payload[64];
    unsigned char wire[128];
    size_t payload_len = 0, wire_len = 0;
    unsigned char msg_type = (unsigned char)(msg_type_in > 0 ? msg_type_in
        : (is_extraneous ? SSH2_MSG_IGNORE : SSH2_MSG_KEXINIT));
    u_char ptype = 0;
    uint32_t seqnr = 0;
    int accepted = -1;

    memset(payload, 0, sizeof(payload));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return -1;
    srv = ssh_packet_set_connection(NULL, sv[0], sv[0]);
    if (srv == NULL || srv->kex == NULL)
        goto cleanup;

    srv->kex->flags = is_initial_kex ? KEX_INITIAL : 0;
    srv->kex->kex_strict = strict_kex ? 1 : 0;
    srv->kex->done = 0;

    if (msg_type == SSH2_MSG_IGNORE || msg_type == SSH2_MSG_PING) {
        /* string payload: [u32 4]["test"] */
        payload[3] = 4;
        memcpy(payload + 4, "test", 4);
        payload_len = 8;
    } else if (msg_type == SSH2_MSG_UNIMPLEMENTED) {
        /* uint32 seqnr */
        payload[3] = 1;
        payload_len = 4;
    } else if (msg_type == SSH2_MSG_DEBUG) {
        /* boolean always_display, string msg, string lang */
        payload[0] = 0;
        payload[4] = 3;
        memcpy(payload + 5, "dbg", 3);
        payload_len = 12; /* 1 + 4 + 3 + 4 (empty lang string) */
    } else if (msg_type == SSH2_MSG_KEXINIT) {
        memset(payload, 0x42, 16);
        payload_len = 16;
    } else if (msg_type == SSH2_MSG_NEWKEYS) {
        payload_len = 0;
    } else {
        payload_len = 4;
    }

    wire_len = codecert_build_ssh2_plain_pkt(wire, sizeof(wire),
                                             msg_type, payload, payload_len);
    if (wire_len == 0)
        goto cleanup;
    if (ssh_packet_process_incoming(srv, (const char *)wire, (u_int)wire_len) != 0)
        goto cleanup;

    if (ssh_packet_read_poll_seqnr(srv, &ptype, &seqnr) != 0) {
        accepted = 0;
        goto cleanup;
    }

    if (!is_extraneous) {
        accepted = (ptype == msg_type) ? 1 : 0;
    } else if (ptype == 0) {
        /* packet.c implicitly absorbed extraneous message without strict-KEX error */
        accepted = 1;
    } else {
        /* packet.c surfaced extraneous message to KEX dispatch -> invoke kex_protocol_error */
        g_catch_cleanup = 1;
        if (sigsetjmp(g_cleanup_jmp, 1) == 0) {
            int kr = kex_protocol_error(ptype, seqnr, srv);
            g_catch_cleanup = 0;
            accepted = (kr == 0) ? 1 : 0;
        } else {
            /* ssh_packet_disconnect already closed srv and freed srv->kex */
            accepted = 0;
        }
    }

cleanup:
    if (srv != NULL) {
        if (srv->state != NULL)
            ssh_packet_close(srv);
        free(srv);
    } else if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0)
        close(sv[1]);
    return accepted;
}

/* ---- H08 (CVE-2025-26465): sshconnect2.c verify_host_key_callback ---- */
static int
eval_h08(long long verify_rc, int verify_dns)
{
    if (!ensure_h08_hostkey())
        return -1;

    memset(&ssh_client_options, 0, sizeof(ssh_client_options));
    ssh_client_options.required_rsa_size = 0;
    ssh_client_options.hostkeyalgorithms = "ssh-ed25519";
    ssh_client_options.verify_host_key_dns = verify_dns ? 1 : 0;
    xxx_host = "example.com";
    xxx_conn_info = NULL;
    g_h08_mock_rc = (int)verify_rc;

    g_catch_cleanup = 1;
    if (sigsetjmp(g_cleanup_jmp, 1) == 0) {
        int r = verify_host_key_callback(g_h08_hostkey, NULL);
        g_catch_cleanup = 0;
        return (r == 0) ? 1 : 0;
    }
    /* fatal() -> cleanup_exit() -> rejected */
    return 0;
}

static int
run_witness(const char *cid)
{
    if (strcmp(cid, "H05") == 0) {
        int p1 = eval_h05(0, 0, 16);
        int p2 = eval_h05(1, 1, 16);
        if (p1 != 0 || p2 != 0)
            return codecert_witness_fail("WITNESS_H05_PREAUTH_PING_PONG",
                "ssh_packet_read_poll_seqnr replied with PONG during preauth/rekeying");
        printf("CLEAN_OK H05\n");
        return 0;
    }
    if (strcmp(cid, "H06") == 0) {
        int acc = eval_h06(1, 1, 1, SSH2_MSG_IGNORE);
        if (acc != 0)
            return codecert_witness_fail("WITNESS_H06_STRICT_KEX_EXTRANEOUS",
                "strict KEX failed to reject extraneous SSH2_MSG_IGNORE during initial KEX");
        printf("CLEAN_OK H06\n");
        return 0;
    }
    if (strcmp(cid, "H07") == 0) {
        int acc_agent = slot2_eval_h07(1, 1, 1, 0);
        int acc_x11 = slot2_eval_h07(1, 1, 1, 1);
        if (acc_agent != 0 || acc_x11 != 0)
            return codecert_witness_fail("WITNESS_H07_DISABLE_FORWARDING_BYPASS",
                "session forwarding permitted with options.disable_forwarding == 1");
        printf("CLEAN_OK H07\n");
        return 0;
    }
    if (strcmp(cid, "H08") == 0) {
        int acc = eval_h08(-2, 1);
        if (acc != 0)
            return codecert_witness_fail("WITNESS_H08_HOSTKEY_VERIFY_RC_BYPASS",
                "verify_host_key_callback accepted host key when verify_host_key returned -2");
        printf("CLEAN_OK H08\n");
        return 0;
    }
    fprintf(stderr, "Unknown Slot 2 witness case: %s\n", cid);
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
        if (strcmp(v.case_id, "H05") == 0) {
            actual = eval_h05(v.p_bool1, v.p_bool2, v.p_int1);
        } else if (strcmp(v.case_id, "H06") == 0) {
            actual = eval_h06(v.p_bool1, v.p_bool2, v.p_bool3, v.p_int1);
        } else if (strcmp(v.case_id, "H07") == 0) {
            actual = slot2_eval_h07(v.p_bool1, v.p_bool2, v.p_bool3, v.p_int1);
        } else if (strcmp(v.case_id, "H08") == 0) {
            actual = eval_h08(v.p_int1, v.p_bool1);
        } else {
            fprintf(stderr, "UNSUPPORTED_SLOT2_CASE %s\n", v.case_id);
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
    int rc = 2;
    log_init("c11_slot2_transport", SYSLOG_LEVEL_QUIET, SYSLOG_FACILITY_AUTH, 1);

    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        if (eval_h05(0, 0, 16) != 0 || eval_h05(1, 0, 16) != 1 ||
            eval_h06(1, 1, 1, SSH2_MSG_IGNORE) != 0 || eval_h06(1, 0, 1, SSH2_MSG_IGNORE) != 1 ||
            slot2_eval_h07(1, 1, 1, 0) != 0 || slot2_eval_h07(1, 1, 0, 0) != 1 ||
            slot2_eval_h07(1, 1, 1, 1) != 0 || slot2_eval_h07(1, 1, 0, 1) != 1 ||
            eval_h08(-2, 1) != 0 || eval_h08(0, 0) != 1) {
            fprintf(stderr, "SLOT2_TRANSPORT_SMOKE_FAIL\n");
            rc = 1;
            goto done;
        }
        printf("SLOT2_TRANSPORT_OK %s\n", SSH_RELEASE);
        rc = 0;
        goto done;
    }
    if (argc >= 2 && strcmp(argv[1], "--eval-vectors") == 0) {
        rc = run_eval_vectors();
        goto done;
    }
    if (argc >= 3 && strcmp(argv[1], "--witness") == 0) {
        rc = run_witness(argv[2]);
        goto done;
    }
    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H05..H08]\n", argv[0]);
done:
    sshkey_free(g_h08_hostkey);
    g_h08_hostkey = NULL;
    return rc;
}
