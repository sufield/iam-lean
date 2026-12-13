# Lean toolchain for building iam-lean and running its extractor examples.
# Build:  docker build -f .devcontainer/lean.Dockerfile -t iam-lean:latest .
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git jq && rm -rf /var/lib/apt/lists/*
COPY lean-toolchain /tmp/lean-toolchain
ENV ELAN_HOME=/opt/elan PATH=/opt/elan/bin:$PATH
RUN curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh -o /tmp/elan-init.sh \
 && sh /tmp/elan-init.sh -y --no-modify-path --default-toolchain "$(cat /tmp/lean-toolchain)" \
 && rm /tmp/elan-init.sh && lean --version
WORKDIR /work
