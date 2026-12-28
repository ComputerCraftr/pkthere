# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

FROM alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b

ARG PKTHERE_CANDIDATE_MANIFEST_SHA256
ARG PKTHERE_CANDIDATE_TREE
ARG PKTHERE_GIT_OBJECT_FORMAT
ARG PKTHERE_RUNTIME_TREE
LABEL org.pkthere.candidate-manifest-sha256=${PKTHERE_CANDIDATE_MANIFEST_SHA256}
LABEL org.pkthere.candidate-tree=${PKTHERE_CANDIDATE_TREE}
LABEL org.pkthere.runtime-tree=${PKTHERE_RUNTIME_TREE}
ENV PKTHERE_CANDIDATE_PLAN=/usr/local/libexec/pkthere/candidate-plan.json
ENV PKTHERE_IMPORTED_CANDIDATE_TREE=${PKTHERE_CANDIDATE_TREE}
ENV PKTHERE_IMPORTED_GIT_OBJECT_FORMAT=${PKTHERE_GIT_OBJECT_FORMAT}
ENV PKTHERE_RUNTIME_CANDIDATE_IMAGE=1

RUN apk add --no-cache \
    iputils \
    iptables \
    libpcap \
    libcap \
    py3-pip \
    python3 \
    su-exec \
    && pip3 install --no-compile --break-system-packages --no-cache-dir scapy==2.7.0 \
    && addgroup -S pkthere \
    && adduser -S -G pkthere pkthere

ENV PYTHONDONTWRITEBYTECODE=1

COPY .artifacts/alpine/ /usr/local/libexec/pkthere/
COPY .artifacts/alpine/runtime-source/ /opt/pkthere/

RUN test -n "${PKTHERE_CANDIDATE_MANIFEST_SHA256}" \
    && test -n "${PKTHERE_GIT_OBJECT_FORMAT}" \
    && printf '%s  %s\n' "${PKTHERE_CANDIDATE_MANIFEST_SHA256}" \
        /usr/local/libexec/pkthere/portable-artifact-evidence.json \
        | sha256sum -c -

WORKDIR /opt/pkthere
ENTRYPOINT ["python3", "-B", "-m", "docker.alpine.harness"]
