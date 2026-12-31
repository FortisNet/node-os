# Node OS 0.16.1 security review

## What changes on installation

The standard disk and both containers use newly signed runtime packages.
Install the new image to receive these changes. Updating the standalone
Node service cannot replace the operating system libraries.

| Finding | Runtime evidence | Correction |
| --- | --- | --- |
| [CVE-2026-157324](https://nvd.nist.gov/vuln/detail/CVE-2026-157324) | Neither BusyBox profile enables the HTTP server or CGI. | Reject either build if the final applet list contains `httpd`. |
| [CVE-2026-157325](https://www.cve.org/CVERecord?id=CVE-2026-157325) | Both profiles contain wget. | Clear inherited URL credentials when parsing an absolute redirect without user information. Keep relative paths on their existing authority. |
| [CVE-2026-120664](https://openssl-library.org/news/vulnerabilities-3.5/) | The runtime libraries and the native controller build from OpenSSL 3.5.10. | Apply the [upstream 3.5 branch correction](https://github.com/openssl/openssl/commit/7b8b76968ed09e0d9b9e4a920f269c4b639953f9) to both builds. Reject a missing patch digest when packaging the shared libraries. |

The BusyBox change is local to FortisNet. An absolute redirect to the same
server may require authentication again. Use relative redirects to retain
the original credentials. Avoid putting passwords in URLs or adding a
manual Authorization header to a command that follows redirects.

OpenSSL's fix stops further RFC 3779 processing for an invalid extension.
The upstream advisory describes an application that continues after
certificate validation errors. The shipped Node service (0.0.12) and
FortisWire gateway (32c29a6) are independently signed artifacts with
their own static dependencies. They have not been rebuilt by this OS
release. The reviewed clients use strict verification or the default
callback. This review does not exempt other OpenSSL copies from future
updates or make claims about arbitrary software installed by operators.

## How to check the fixes

1. Use the [source build instructions](sources.md) for each architecture.
   Run the OpenSSL and BusyBox builds twice in separate directories.
   Compare each pair of SHA256SUMS files. Include the reduced VM profile.
   BusyBox runs [a loopback test](../tests/busybox_redirect_check.py) in
   the isolated build container. A relative path must retain authentication.
   A different port must receive no inherited Authorization header.
2. The signed runtime snapshot uses OpenSSL 3.5.10-r101 and BusyBox
   1.37.0_p1-r102 (r103 for the reduced VM). Check the pinned index,
   package signatures, locked versions and signed root archives before
   building the images. The kernel APK stays byte-identical.
3. For a container's published SPDX file run the command below with
   `arch` set to `x86_64` or `aarch64`. The assessment requires the exact
   package names, revisions, package URLs, architecture, reviewed patch
   digests and [installed binary hashes](../image/runtime-security.json).
   It also checks the [musl evidence](musl-security-review.md).
   Unknown or changed inputs cause CI to scan without this assessment.

~~~sh
python3 -m tools.runtime_vex "$arch" "$sbom" > runtime-vex.json
python3 -B tests/runtime_vex_test.py
~~~

The VEX statements apply only to these container builds. Never reuse
the file for a VM, another build or another architecture. The scan keeps
the reviewed findings visible. Weekly registry scans remain independent.
