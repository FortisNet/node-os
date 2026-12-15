FROM alpine:3.24 AS edge
RUN apk add --no-cache nginx
COPY service/nginx.conf /etc/nginx/nginx.conf
USER 10001:10001
ENTRYPOINT ["nginx", "-g", "daemon off;"]

FROM alpine:3.24 AS api
RUN apk add --no-cache py3-gunicorn openssh-client-default && adduser -D -u 10001 web
COPY device_api.py /opt/web/
COPY service/enrollment_ssh_config /etc/fortis/enrollment_ssh_config
WORKDIR /opt/web
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
ENTRYPOINT ["gunicorn","--bind","unix:/run/enrollment/web.sock","--umask","0077","--workers","3","--timeout","55","--graceful-timeout","55","--worker-tmp-dir","/tmp","device_api:application"]

FROM alpine:3.24 AS issuer
RUN apk add --no-cache python3 openssl openssh-client-default openssh-server && \
    adduser -D -u 10002 enrollment && sed -i 's/^enrollment:!:/enrollment:*:/' /etc/shadow
COPY enrollment.py issue-device.sh /opt/fortis/
COPY service/sshd_config /etc/ssh/sshd_config
ENTRYPOINT ["/usr/sbin/sshd","-D","-e"]

# Only Caddy can write to this socket. It overwrites X-Real-IP.
FROM edge AS socket
USER root
RUN sed -i -e 's@listen 8443 ssl;@listen unix:/run/edge/enroll.sock;@' \
    -e '/^[[:space:]]*ssl_/d' -e 's/\$binary_remote_addr/\$http_x_real_ip/' \
    -e '/location = \/api\/enroll {/a\            if ($http_x_real_ip = "") { return 400; }' /etc/nginx/nginx.conf
USER 10001:10001
