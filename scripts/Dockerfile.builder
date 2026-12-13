# Exact qualified Linux AMD64 builder images. No package updates.
FROM docker.io/library/rust@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS gateway

# Native static CRT/libc, with Rust static unwind archive (see build.sh).
FROM docker.io/library/rust@sha256:1516edc7c08f794dd10cb88f2d23e07d1b95867cd381c1c2178030918166d391 AS musl
