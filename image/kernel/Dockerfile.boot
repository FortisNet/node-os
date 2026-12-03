# QEMU boot checks use Alpine's emulator and Ubuntu's OVMF firmware.
FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac AS firmware
RUN apt-get update && apt-get install -y --no-install-recommends ovmf \
    && rm -rf /var/lib/apt/lists/*

FROM alpine@sha256:71e9b7bae160ba167fa17414401b94cbcdaf3c32feeab9298bd794a2a0614c35
RUN apk add --no-cache qemu-system-x86_64 qemu-img cdrkit coreutils openssh-client-default
COPY --from=firmware /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd /usr/share/OVMF/
