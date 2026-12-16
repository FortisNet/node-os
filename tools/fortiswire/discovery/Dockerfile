FROM alpine:3.24 AS build
RUN apk add --no-cache g++ linux-headers nlohmann-json openssl-dev curl-dev
WORKDIR /build
COPY service/common.h service/
COPY discovery/*.cpp discovery/
RUN g++ -std=c++23 -O2 -static -s discovery/receipt.cpp -o receipt && ./receipt --self-test && \
    g++ -std=c++23 -O2 discovery/canary.cpp -o canary && \
    g++ -std=c++23 -O2 discovery/monitor.cpp -lcrypto -lcurl -o monitor && ./monitor --self-test
FROM alpine:3.24
RUN apk add --no-cache libstdc++ libcurl ca-certificates iproute2
COPY --from=build /build/canary /build/monitor /build/receipt /bin/
WORKDIR /identity
ENTRYPOINT ["/bin/canary"]
