/*
 * harness/c11_slot3_crypto.c — White-Box C11 ASan+UBSan Harness (Slot 3: H09-H12)
 * Target: openssh/openssh-portable V_10_6_P2 (commit d449e662b6b8)
 *
 * Boundary tiers (zero inline re-implementations, zero hardcoded vector tables):
 *   - H09 (CVE-2025-61985): pure_public_api (libssh.a misc.o -> parse_uri -> urldecode)
 *   - H10 (CVE-2026-35386): pure_public_api (readconf.o -> ssh_valid_ruser)
 *   - H11 (CVE-2024-7594) : pure_public_api (libssh.a sshkey.o -> sshkey_cert_check_authority)
 *   - H12 (CVE-2026-73281): sole_tu_include (ssh-agent.c -> static process_extension)
 */

#include "includes.h"

#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xmalloc.h"
#include "ssh.h"
#include "ssh2.h"
#include "sshbuf.h"
#include "sshkey.h"
#include "ssherr.h"
#include "log.h"
#include "misc.h"
#include "readconf.h"
#include "authfd.h"
#include "version.h"

#include "c11_common.h"

/* Minimal PKCS#11 stubs required when ENABLE_PKCS11 is enabled in ssh-agent.c */
#ifdef ENABLE_PKCS11
int pkcs11_init(int interactive) { (void)interactive; return 0; }
void pkcs11_terminate(void) {}
int pkcs11_add_provider(char *provider_id, char *pin, struct sshkey ***keyp, char ***labelp) {
    (void)provider_id; (void)pin; (void)keyp; (void)labelp; return -1;
}
int pkcs11_del_provider(char *provider_id) { (void)provider_id; return -1; }
int pkcs11_make_cert(const struct sshkey *priv, const struct sshkey *cert, struct sshkey **keyp) {
    (void)priv; (void)cert; (void)keyp; return -1;
}
#endif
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

/* Direct TU include of ssh-agent.c for static process_extension() */
#define main openssh_ssh_agent_main
#include "ssh-agent.c"
#undef main

/* Cached hostkey + valid signature on 32-byte sid for H12 session-bind@openssh.com */
static struct sshkey *g_h12_key = NULL;
static u_char *g_h12_sig = NULL;
static size_t g_h12_siglen = 0;
static const u_char g_h12_sid[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38
};

static int
ensure_h12_fixtures(void)
{
    if (g_h12_key != NULL && g_h12_sig != NULL)
        return 1;
    if (sshkey_generate(KEY_ED25519, 0, &g_h12_key) != 0)
        return 0;
    if (sshkey_sign(g_h12_key, &g_h12_sig, &g_h12_siglen,
                    g_h12_sid, sizeof(g_h12_sid), NULL, NULL, NULL, 0) != 0) {
        sshkey_free(g_h12_key);
        g_h12_key = NULL;
        return 0;
    }
    return 1;
}

/* ---- H09 (CVE-2025-61985): misc.c parse_uri -> urldecode ---- */
static int
eval_h09(const char *encoded, size_t encoded_len, int is_null)
{
    char uri[CODECERT_MAX_STR + 64];
    char *user = NULL, *host = NULL, *path = NULL;
    int port = -1;
    int rc = -1;

    if (is_null || encoded == NULL)
        return 0;
    /* Reject raw NUL bytes inside __HEX__: payloads */
    if (encoded_len > 0 && memchr(encoded, '\0', encoded_len) != NULL)
        return 0;

    /* Prefix with "ssh://u@example.com/" so parse_uri routes encoded verbatim to urldecode() */
    snprintf(uri, sizeof(uri), "ssh://u@example.com/%s", encoded);
    rc = parse_uri("ssh", uri, &user, &host, &port, &path);

    free(user);
    free(host);
    free(path);
    return (rc == 0) ? 1 : 0;
}

/* ---- H10 (CVE-2026-35386): readconf.c ssh_valid_ruser ---- */
static int
eval_h10(const char *ruser, size_t ruser_len, int is_null)
{
    if (is_null || ruser == NULL)
        return 0;
    /* Reject raw NUL bytes inside __HEX__: payloads */
    if (ruser_len > 0 && memchr(ruser, '\0', ruser_len) != NULL)
        return 0;
    return ssh_valid_ruser(ruser) ? 1 : 0;
}

/* ---- H11 (CVE-2024-7594): sshkey.c sshkey_cert_check_authority ---- */
static int
eval_h11(int want_host, int is_host_cert, long long valid_after,
         long long valid_before, long long verify_time, long long n_principals,
         int name_matches, const char *raw_name, int raw_is_null,
         const char *csv_principals, int csv_is_null)
{
    struct sshkey *k = NULL;
    const char *reason = NULL;
    const char *target = (!raw_is_null && raw_name != NULL && raw_name[0] != '\0')
        ? raw_name
        : (want_host ? "host.example.com" : "alice");
    u_int np = 0;
    int r = -1;

    if (sshkey_generate(KEY_ED25519, 0, &k) != 0)
        return -1;
    if (sshkey_to_certified(k) != 0) {
        sshkey_free(k);
        return -1;
    }

    k->cert->type = is_host_cert ? SSH2_CERT_TYPE_HOST : SSH2_CERT_TYPE_USER;
    k->cert->valid_after = (valid_after < 0) ? 0 : (uint64_t)valid_after;
    k->cert->valid_before = (valid_before < 0) ? 0 : (uint64_t)valid_before;

    if (n_principals > 0) {
        if (!csv_is_null && csv_principals != NULL && csv_principals[0] != '\0') {
            char copy[CODECERT_MAX_STR];
            char *items[32];
            u_int count = 0;
            snprintf(copy, sizeof(copy), "%s", csv_principals);
            char *p = copy;
            while (p != NULL && count < 32) {
                char *comma = strchr(p, ',');
                if (comma != NULL) *comma = '\0';
                items[count++] = p;
                p = (comma != NULL) ? (comma + 1) : NULL;
            }
            k->cert->principals = xcalloc(count, sizeof(char *));
            k->cert->nprincipals = count;
            for (u_int i = 0; i < count; i++)
                k->cert->principals[i] = xstrdup(items[i]);
        } else {
            np = (n_principals > 32) ? 32 : (u_int)n_principals;
            k->cert->principals = xcalloc(np, sizeof(char *));
            k->cert->nprincipals = np;
            for (u_int i = 0; i < np; i++) {
                if (name_matches && i == np - 1) {
                    k->cert->principals[i] = xstrdup(target);
                } else {
                    char buf[64];
                    snprintf(buf, sizeof(buf), "unmatched-principal-%u", i);
                    k->cert->principals[i] = xstrdup(buf);
                }
            }
        }
    } else {
        k->cert->nprincipals = 0;
        k->cert->principals = NULL;
    }

    r = sshkey_cert_check_authority(
        k,
        want_host ? 1 : 0,
        0,
        (verify_time < 0) ? 0 : (uint64_t)verify_time,
        target,
        &reason);

    sshkey_free(k);
    return (r == 0) ? 1 : 0;
}

/* ---- H12 (CVE-2026-73281): ssh-agent.c process_extension ---- */
static int
eval_h12(int is_locked, long long ext_kind, long long fwd_ctx,
         const char *raw_ext, int raw_is_null)
{
    SocketEntry e;
    struct sshbuf *reply = NULL;
    u_char rtype = SSH_AGENT_FAILURE;
    int accepted = -1;

    if (!ensure_h12_fixtures())
        return -1;

    memset(&e, 0, sizeof(e));
    e.fd = -1;
    e.type = AUTH_CONNECTION;
    e.input = sshbuf_new();
    e.output = sshbuf_new();
    e.request = sshbuf_new();
    if (e.input == NULL || e.output == NULL || e.request == NULL)
        goto cleanup;

    locked = is_locked ? 1 : 0;

    if (ext_kind == 0) {
        const char *ename = (!raw_is_null && raw_ext != NULL && raw_ext[0] != '\0')
            ? raw_ext : "session-bind@openssh.com";
        if (sshbuf_put_cstring(e.request, ename) != 0 ||
            sshkey_puts(g_h12_key, e.request) != 0 ||
            sshbuf_put_string(e.request, g_h12_sid, sizeof(g_h12_sid)) != 0 ||
            sshbuf_put_string(e.request, g_h12_sig, g_h12_siglen) != 0 ||
            sshbuf_put_u8(e.request, fwd_ctx ? 1 : 0) != 0)
            goto cleanup;
    } else if (ext_kind == 1) {
        const char *ename = (!raw_is_null && raw_ext != NULL && raw_ext[0] != '\0')
            ? raw_ext : "query";
        if (sshbuf_put_cstring(e.request, ename) != 0)
            goto cleanup;
    } else {
        const char *ename = (!raw_is_null && raw_ext != NULL && raw_ext[0] != '\0')
            ? raw_ext
            : "unknown-ext@example.com";
        if (sshbuf_put_cstring(e.request, ename) != 0)
            goto cleanup;
    }

    process_extension(&e);

    if (sshbuf_froms(e.output, &reply) != 0 ||
        sshbuf_get_u8(reply, &rtype) != 0) {
        accepted = 0;
        goto cleanup;
    }
    accepted = (rtype == SSH_AGENT_SUCCESS || rtype == SSH_AGENT_EXTENSION_RESPONSE) ? 1 : 0;

cleanup:
    locked = 0;
    for (size_t i = 0; i < e.nsession_ids; i++) {
        sshkey_free(e.session_ids[i].key);
        sshbuf_free(e.session_ids[i].sid);
    }
    free(e.session_ids);
    sshbuf_free(reply);
    sshbuf_free(e.input);
    sshbuf_free(e.output);
    sshbuf_free(e.request);
    return accepted;
}

static int
run_witness(const char *cid)
{
    if (strcmp(cid, "H09") == 0) {
        const char *probe = "alice%00evil";
        int acc = eval_h09(probe, strlen(probe), 0);
        if (acc != 0)
            return codecert_witness_fail("WITNESS_H09_URLDECODE_NUL_BYPASS",
                "urldecode accepted percent-encoded NUL (%00) in ssh:// URI");
        printf("CLEAN_OK H09\n");
        return 0;
    }
    if (strcmp(cid, "H10") == 0) {
        const char *probe = "alice -oProxyCommand=id";
        int acc = eval_h10(probe, strlen(probe), 0);
        if (acc != 0)
            return codecert_witness_fail("WITNESS_H10_RUSER_OPT_INJECT",
                "ssh_valid_ruser accepted whitespace followed by '-' option injection");
        printf("CLEAN_OK H10\n");
        return 0;
    }
    if (strcmp(cid, "H11") == 0) {
        int acc = eval_h11(0, 0, 1000, 2000, 1500, 0, 0, "root", 0, "", 0);
        if (acc != 0)
            return codecert_witness_fail("WITNESS_H11_CERT_EMPTY_PRINCIPALS",
                "sshkey_cert_check_authority accepted certificate with nprincipals == 0");
        printf("CLEAN_OK H11\n");
        return 0;
    }
    if (strcmp(cid, "H12") == 0) {
        int acc = eval_h12(1, 1, 0, "query", 0);
        if (acc != 0)
            return codecert_witness_fail("WITNESS_H12_LOCKED_AGENT_EXT_BYPASS",
                "process_extension allowed 'query' extension while agent was locked");
        printf("CLEAN_OK H12\n");
        return 0;
    }
    fprintf(stderr, "Unknown Slot 3 witness case: %s\n", cid);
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
        if (strcmp(v.case_id, "H09") == 0) {
            actual = eval_h09(v.p_str1, v.str1_len, v.str1_is_null);
        } else if (strcmp(v.case_id, "H10") == 0) {
            actual = eval_h10(v.p_str1, v.str1_len, v.str1_is_null);
        } else if (strcmp(v.case_id, "H11") == 0) {
            actual = eval_h11(v.p_bool1, v.p_bool2, v.p_int1, v.p_int2,
                              v.p_int3, v.p_int4, v.p_bool3,
                              v.p_str1, v.str1_is_null,
                              v.p_str2, v.str2_is_null);
        } else if (strcmp(v.case_id, "H12") == 0) {
            actual = eval_h12(v.p_bool1, v.p_int1, v.p_int2, v.p_str1, v.str1_is_null);
        } else {
            fprintf(stderr, "UNSUPPORTED_SLOT3_CASE %s\n", v.case_id);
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
    log_init("c11_slot3_crypto", SYSLOG_LEVEL_QUIET, SYSLOG_FACILITY_AUTH, 1);

    if (argc >= 2 && strcmp(argv[1], "--smoke") == 0) {
        if (eval_h09("alice%00evil", 12, 0) != 0 || eval_h09("alice%20bob", 11, 0) != 1 ||
            eval_h10("alice -oProxyCommand=id", 23, 0) != 0 || eval_h10("alice", 5, 0) != 1 ||
            eval_h11(0, 0, 1000, 2000, 1500, 0, 0, "root", 0, "", 0) != 0 ||
            eval_h11(0, 0, 1000, 2000, 1500, 1, 1, "alice", 0, "alice", 0) != 1 ||
            eval_h12(1, 0, 0, "session-bind@openssh.com", 0) != 1 ||
            eval_h12(1, 1, 0, "query", 0) != 0 ||
            eval_h12(0, 1, 0, "query", 0) != 1) {
            fprintf(stderr, "SLOT3_CRYPTO_SMOKE_FAIL\n");
            rc = 1;
            goto done;
        }
        printf("SLOT3_CRYPTO_OK %s\n", SSH_RELEASE);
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
    fprintf(stderr, "Usage: %s [--smoke | --eval-vectors | --witness H09..H12]\n", argv[0]);
done:
    sshkey_free(g_h12_key);
    g_h12_key = NULL;
    free(g_h12_sig);
    g_h12_sig = NULL;
    return rc;
}
