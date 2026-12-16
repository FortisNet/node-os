FROM alpine:3.24 AS native
RUN apk add --no-cache g++ nlohmann-json openssl-dev sqlite-dev
WORKDIR /build
COPY service/*.h service/*.cpp ./
RUN g++ -std=c++23 -O2 -pthread api.cpp -lcrypto -o api && \
    g++ -std=c++23 -O2 -pthread issuer.cpp -lcrypto -lsqlite3 -o issuer && \
    g++ -std=c++23 -O2 -pthread health.cpp -lcrypto -lsqlite3 -o health

FROM alpine:3.24 AS edge
RUN apk add --no-cache nginx
COPY service/nginx.conf /etc/nginx/nginx.conf
USER 10001:10001
ENTRYPOINT ["nginx", "-g", "daemon off;"]

FROM alpine:3.24 AS api
RUN apk add --no-cache libstdc++ libcrypto3 openssh-client-default && adduser -D -u 10001 web
COPY --from=native /build/api /opt/web/api
COPY service/enrollment_ssh_config /etc/fortis/enrollment_ssh_config
USER 10001:10001
ENTRYPOINT ["/opt/web/api"]

FROM alpine:3.24 AS issuer
RUN apk add --no-cache libstdc++ libcrypto3 sqlite-libs openssh-client-default openssh-server && \
    adduser -D -u 10002 enrollment && sed -i 's/^enrollment:!:/enrollment:*:/' /etc/shadow
COPY --from=native /build/issuer /build/health /opt/fortis/
COPY service/sshd_config /etc/ssh/sshd_config
ENTRYPOINT ["/usr/sbin/sshd","-D","-e"]

FROM edge AS socket
USER root
RUN sed -i -e 's@listen 8443 ssl;@listen unix:/run/edge/enroll.sock;@' \
    -e '/^[[:space:]]*ssl_/d' -e 's/\$binary_remote_addr/\$http_x_real_ip/' \
    -e '/location = \/api\/enroll {/a\            if ($http_x_real_ip = "") { return 400; }' /etc/nginx/nginx.conf
USER 10001:10001
