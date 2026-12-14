# The image `make ci-linux` runs the Linux jobs of .github/workflows/ci.yml in: the runner's
# Ubuntu, with the packages those jobs install. It holds no source: the Makefile mounts the
# repository at /src. Built from standard input, with no build context.
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y \
        build-essential clang cmake git ninja-build python3 util-linux

# ThreadSanitizer cannot map its shadow memory when the kernel randomises addresses with more
# than 28 bits: the command runs without address randomisation then.
COPY --chmod=755 <<'SH' /usr/local/bin/ci-run
#!/bin/sh
bits=$(cat /proc/sys/vm/mmap_rnd_bits 2>/dev/null || echo 0)
if [ "$bits" -gt 28 ]; then
    exec setarch "$(uname -m)" -R "$@"
fi
exec "$@"
SH

WORKDIR /src
ENTRYPOINT ["/usr/local/bin/ci-run"]
