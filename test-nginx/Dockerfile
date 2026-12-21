# TEST USE ONLY: deliberately weak RSA 1024 self-signed TLS server on OpenSSL 3.5+.
FROM alpine:3.22

RUN apk add --no-cache nginx openssl \
    && mkdir -p /etc/nginx/certs /run/nginx \
    && OPENSSL_VER="$(openssl version | awk '{print $2}')" \
    && echo "Installed OpenSSL version: ${OPENSSL_VER}" \
    && if ! echo "${OPENSSL_VER}" | awk -F. '{ if ($1 > 3 || ($1 == 3 && $2 >= 5)) exit 0; else exit 1 }'; then \
         echo "ERROR: OpenSSL 3.5 or later is required for X25519MLKEM768" >&2; \
         exit 1; \
       fi

COPY openssl-test.cnf /etc/ssl/openssl-test.cnf
COPY nginx.conf /etc/nginx/nginx.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENV OPENSSL_CONF=/etc/ssl/openssl-test.cnf

EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
