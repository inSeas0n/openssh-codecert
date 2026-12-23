/*
 * harness/c11_common.h — Shared stdin TSV vector decoder & witness helpers
 * for OpenSSHCodeCert (#75) WSL2 clang-18 ASan+UBSan C11 slot harnesses.
 *
 * Enforces verbatim __NULL__ / __EMPTY__ string passthrough and deterministic
 * WITNESS_* diagnostics on injected bug failure. Zero system()/popen()/exec*().
 */
#ifndef OPENSSH_CODECERT_C11_COMMON_H
#define OPENSSH_CODECERT_C11_COMMON_H

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CODECERT_MAX_LINE 16384
#define CODECERT_MAX_STR  4096

typedef struct {
    char id[128];
    char case_id[32];
    int expected_accept;
    long long p_int1;
    long long p_int2;
    long long p_int3;
    long long p_int4;
    int p_bool1;
    int p_bool2;
    int p_bool3;
    int str1_is_null;
    int str2_is_null;
    size_t str1_len;
    size_t str2_len;
    char p_str1[CODECERT_MAX_STR];
    char p_str2[CODECERT_MAX_STR];
} CodeCertVector;

static inline int
codecert_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static inline void
codecert_decode_token(const char *tok, char *dst, size_t dst_cap, int *is_null, size_t *out_len)
{
    *is_null = 0;
    *out_len = 0;
    if (tok == NULL || strcmp(tok, "__NULL__") == 0) {
        *is_null = 1;
        if (dst_cap > 0) dst[0] = '\0';
        return;
    }
    if (strcmp(tok, "__EMPTY__") == 0) {
        if (dst_cap > 0) dst[0] = '\0';
        return;
    }
    /* Decode hex-escaped __HEX__:... verbatim bytes (supports control chars & tabs/newlines). */
    if (strncmp(tok, "__HEX__:", 8) == 0) {
        const char *hex = tok + 8;
        size_t o = 0;
        while (hex[0] != '\0' && hex[1] != '\0' && o + 1 < dst_cap) {
            int hi = codecert_hex_nibble(hex[0]);
            int lo = codecert_hex_nibble(hex[1]);
            if (hi < 0 || lo < 0) break;
            dst[o++] = (char)((hi << 4) | lo);
            hex += 2;
        }
        dst[o] = '\0';
        *out_len = o;
        return;
    }
    size_t n = strlen(tok);
    if (n >= dst_cap) n = dst_cap - 1;
    memcpy(dst, tok, n);
    dst[n] = '\0';
    *out_len = n;
}

/*
 * Parse a 12-field TAB-separated line:
 *   id\tcase_id\texpected_accept\tp_int1\tp_int2\tp_int3\tp_int4\tp_bool1\tp_bool2\tp_bool3\tp_str1\tp_str2
 */
static inline int
codecert_parse_vector_line(char *line, CodeCertVector *out)
{
    char *fields[12];
    int nf = 0;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[--len] = '\0';
    }
    if (len == 0) return 0;

    char *p = line;
    fields[nf++] = p;
    while (*p != '\0' && nf < 12) {
        if (*p == '\t') {
            *p = '\0';
            fields[nf++] = p + 1;
        }
        p++;
    }
    if (nf != 12) return -1;

    memset(out, 0, sizeof(*out));
    snprintf(out->id, sizeof(out->id), "%s", fields[0]);
    snprintf(out->case_id, sizeof(out->case_id), "%s", fields[1]);
    out->expected_accept = (int)strtol(fields[2], NULL, 10);
    out->p_int1 = strtoll(fields[3], NULL, 10);
    out->p_int2 = strtoll(fields[4], NULL, 10);
    out->p_int3 = strtoll(fields[5], NULL, 10);
    out->p_int4 = strtoll(fields[6], NULL, 10);
    out->p_bool1 = (int)strtol(fields[7], NULL, 10);
    out->p_bool2 = (int)strtol(fields[8], NULL, 10);
    out->p_bool3 = (int)strtol(fields[9], NULL, 10);
    codecert_decode_token(fields[10], out->p_str1, sizeof(out->p_str1), &out->str1_is_null, &out->str1_len);
    codecert_decode_token(fields[11], out->p_str2, sizeof(out->p_str2), &out->str2_is_null, &out->str2_len);
    return 1;
}

static inline void
codecert_emit_result(const CodeCertVector *v, int actual_accept, const char *detail)
{
    printf("RESULT\t%s\t%s\t%d\t%d\t%s\n",
           v->id,
           v->case_id,
           v->expected_accept ? 1 : 0,
           actual_accept ? 1 : 0,
           detail ? detail : "ok");
    fflush(stdout);
}

static inline int
codecert_witness_fail(const char *token, const char *msg)
{
    fprintf(stderr, "WITNESS_FAILURE %s: %s\n", token, msg ? msg : "invariant violated");
    fflush(stderr);
    return 42;
}

/*
 * Frame an RFC 4253 Section 6 unencrypted ("none" cipher) SSH2 binary packet:
 *   [u32 packet_length][u8 padding_length][u8 msg_type][payload][zero padding]
 * Returns total wire byte length, or 0 if cap is insufficient.
 */
static inline size_t
codecert_build_ssh2_plain_pkt(unsigned char *out, size_t cap,
                              unsigned char msg_type,
                              const unsigned char *payload, size_t payload_len)
{
    size_t body_len = 1 + 1 + payload_len; /* pad_len byte + msg_type + payload */
    size_t pad_len = 8 - ((4 + body_len) % 8);
    if (pad_len < 4)
        pad_len += 8;
    size_t pkt_len = body_len + pad_len;
    size_t total = 4 + pkt_len;
    if (total > cap)
        return 0;
    out[0] = (unsigned char)((pkt_len >> 24) & 0xff);
    out[1] = (unsigned char)((pkt_len >> 16) & 0xff);
    out[2] = (unsigned char)((pkt_len >> 8) & 0xff);
    out[3] = (unsigned char)(pkt_len & 0xff);
    out[4] = (unsigned char)pad_len;
    out[5] = msg_type;
    if (payload_len > 0 && payload != NULL)
        memcpy(out + 6, payload, payload_len);
    memset(out + 6 + payload_len, 0, pad_len);
    return total;
}

#endif /* OPENSSH_CODECERT_C11_COMMON_H */
