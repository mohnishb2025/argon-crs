# Runner image for argon-crs candidate verification.
# node:22-slim pinned by digest (resolved from Docker Hub on 2026-12-09).
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

# /workspace is bind-mounted at run time; /cache is the optional npm cache volume.
# Both containers run as 65534:65534 (nobody) with a read-only root filesystem.
RUN mkdir -p /workspace /cache && chown 65534:65534 /workspace /cache

WORKDIR /workspace
USER 65534:65534
