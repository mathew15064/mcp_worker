# Offline packaging of the exact reviewed Rust binary and unchanged React build.
# Context contains only mcp-worker, ui/ and worker-personal/. No source, environment or SQLite files.
FROM rust@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS runtime-files
COPY mcp-worker /candidate/mcp-worker
RUN set -eu; mkdir -p /rootfs/app/data /rootfs/app/public /rootfs/etc/ssl/certs /rootfs/tmp; \
    ldd /candidate/mcp-worker > /tmp/runtime-ldd; \
    ! grep -q 'not found' /tmp/runtime-ldd; \
    awk '/=> \/.*\(/ {print $3} /^[[:space:]]*\// {print $1}' /tmp/runtime-ldd | while read -r library; do cp --parents -L "$library" /rootfs; done; \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/; \
    printf 'worker:x:1000:1000:Worker:/app:/nonexistent\n' > /rootfs/etc/passwd; \
    printf 'worker:x:1000:\n' > /rootfs/etc/group; \
    printf 'hosts: files dns\n' > /rootfs/etc/nsswitch.conf; \
    cp /candidate/mcp-worker /rootfs/app/mcp-worker; chmod 0555 /rootfs/app/mcp-worker; \
    chown 1000:1000 /rootfs/app/data; chmod 0700 /rootfs/app/data; chmod 1777 /rootfs/tmp

FROM scratch
COPY --from=runtime-files /rootfs/ /
COPY ui/ /app/public/ui/
COPY --chown=0:0 worker-personal/ /app/worker-personal/
WORKDIR /app
USER 1000:1000
ENV NODE_ENV=production PORT=80 HOST=0.0.0.0 DATABASE_PATH=/app/data/mcp_worker.sqlite SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 CMD ["/app/mcp-worker","healthcheck"]
ENTRYPOINT ["/app/mcp-worker"]
CMD ["serve"]
