# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

FROM rust:1.98.0-alpine@sha256:a10e64dd139b7387337c7fbe8aca31b959b57b2fd4c8ae20a02cf1d6ea424dce AS builder

RUN apk add --no-cache \
    bash \
    binutils \
    build-base \
    file \
    git \
    linux-headers \
    musl-dev \
    python3

WORKDIR /workspace
ADD candidate-tree.tar /workspace/
ADD verified-tooling.tar /workspace/verified_tooling/

ENV PKTHERE_PORTABLE_NATIVE_CONTAINER=1
ARG PORTABLE_ARCHITECTURE=aarch64
ARG PKTHERE_IMPORTED_CANDIDATE_TREE
ARG PKTHERE_IMPORTED_GIT_OBJECT_FORMAT
ENV PKTHERE_IMPORTED_CANDIDATE_TREE=${PKTHERE_IMPORTED_CANDIDATE_TREE}
ENV PKTHERE_IMPORTED_GIT_OBJECT_FORMAT=${PKTHERE_IMPORTED_GIT_OBJECT_FORMAT}

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/workspace/target \
    --mount=type=bind,from=pkthere_candidate_plan,source=candidate-plan.json,target=/run/candidate-plan.json \
    PKTHERE_CANDIDATE_PLAN=/run/candidate-plan.json \
    python3 -B -m docker.alpine.portable_build "${PORTABLE_ARCHITECTURE}" \
    --backend native-container \
    --evidence-dir /artifacts/evidence \
    --archive-output /artifacts/alpine

FROM scratch AS export
COPY --from=builder /artifacts/ /
