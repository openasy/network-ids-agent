# syntax=docker/dockerfile:1

# The agent has no runtime dependencies: Node runs the TypeScript sources directly, and it needs no other tool. It
# reads Suricata's eve.json, writes its two rule files and talks to Suricata's command socket (ADR 0070).
FROM ghcr.io/openasy/base-build:0.1.0 AS build
RUN mkdir -p /out/data /out/rules

FROM ghcr.io/openasy/base:0.1.0
COPY package.json ./
COPY agent ./agent
COPY --from=build --chown=nonroot:nonroot /out/data /data
COPY --from=build --chown=nonroot:nonroot /out/rules /rules
# The secret lives sealed in /data. Suricata's log directory is mounted read-only; /rules is the only directory the
# agent writes for Suricata.
ENV PORT=9100 NETWORK_IDS_AGENT_STATE=/data/agent.state
VOLUME /data
EXPOSE 9100
CMD ["agent/main.ts"]
