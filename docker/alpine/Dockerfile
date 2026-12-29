FROM alpine:latest

RUN apk add --no-cache \
    iputils \
    iptables \
    libcap \
    py3-pip \
    python3 \
    su-exec \
    && pip3 install --no-compile --break-system-packages --no-cache-dir scapy \
    && addgroup -S pkthere \
    && adduser -S -G pkthere pkthere

COPY .artifacts/alpine/ /usr/local/libexec/pkthere/
COPY ci/ /opt/pkthere/ci/
COPY verified_tooling/process/*.py /opt/pkthere/verified_tooling/process/
COPY verified_tooling/ci_plan/__init__.py verified_tooling/ci_plan/libtest.py /opt/pkthere/verified_tooling/ci_plan/
COPY verified_tooling/LICENSE /opt/pkthere/verified_tooling/LICENSE
COPY docker/__init__.py /opt/pkthere/docker/__init__.py
COPY docker/alpine/__init__.py /opt/pkthere/docker/alpine/__init__.py
COPY docker/alpine/harness.py /opt/pkthere/docker/alpine/harness.py
COPY docker/alpine/pkthere_harness/ /opt/pkthere/docker/alpine/pkthere_harness/

WORKDIR /opt/pkthere
RUN python3 -B -c "import ci.pkthere_ci.command_runner, ci.pkthere_ci.test_discovery"
ENTRYPOINT ["python3", "-B", "-m", "docker.alpine.harness"]
