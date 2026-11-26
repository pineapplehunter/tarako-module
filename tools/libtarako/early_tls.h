#ifndef TARAKO_EARLY_TLS_H
#define TARAKO_EARLY_TLS_H

#include <openssl/ssl.h>
#include <stdint.h>

#define TARAKO_TLS_BINDING_SIZE 32
#define TARAKO_TLS_CMW_LIMIT 49152
static inline const char *tarako_tls_evidence_type(int tdx)
{
    return tdx ? "application/vnd.tarako.tdx-evidence+json"
               : "application/vnd.tarako.tls-evidence+json";
}

/* Return 1 on success, 0 on failure. Buffers and keys are borrowed. */
struct tarako_tls_callbacks {
    int (*emit)(void *arg, const uint8_t *binder, const uint8_t *spki_hash,
                char *cmw, size_t *length);
    int (*appraise)(void *arg, const uint8_t *binder, const uint8_t *spki_hash,
                    const char *cmw, size_t length);
    void *arg;
    int tdx;
};

int tarako_tls_configure(SSL_CTX *ctx, int server);
int tarako_tls_attach(SSL *ssl, const struct tarako_tls_callbacks *callbacks);
int tarako_tls_socket_timeout(BIO *socket, int seconds);

#endif
