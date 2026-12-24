# Glama-deployable MCP server image for wrg-sigma-rules.
#
# Glama runs automated safety/quality checks against the stdio MCP server
# this image exposes. The image is self-contained — all runtime deps come
# from PyPI, at the exact hashed versions in requirements-lock.txt.
#
# Build:
#   docker build -t wrg-sigma-rules-mcp .
#
# Run (matches Glama's expected invocation; stdio MCP transport):
#   docker run -i --rm wrg-sigma-rules-mcp
#
# References:
#   https://glama.ai/mcp/servers (Glama MCP server catalog)
#   https://modelcontextprotocol.io/quickstart/server

# Pin the multi-platform image index, not its mutable tag. Dependabot's Docker
# ecosystem entry updates this digest in a reviewed change.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Glama best-practice: non-root user for MCP server runtime to limit
# blast radius if a malicious rule body somehow escapes interpreter scope.
RUN groupadd --system mcp && useradd --system --gid mcp --create-home mcp

WORKDIR /app

# Install plugin runtime deps (cache layer; rebuild only when reqs change).
# requirements.txt holds the ranges; the lock is what the image installs.
COPY requirements-lock.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements-lock.txt && pip check

# Copy server entrypoint + tool source. Skills/tests/scripts stay out via
# .dockerignore — Glama runs the MCP server, not the Claude Code plugin
# surface.
# The version comes from a single source: plugin.json. server.py raises an
# explicit error when it cannot read it (no silent fallback), so this line
# is not optional -- .dockerignore carries a matching negative rule.
COPY .claude-plugin/plugin.json ./.claude-plugin/
COPY server.py .
COPY tools/ ./tools/

# resources/ is runtime data, not plugin surface. BOTH published resources
# read from it — the MITRE coverage matrix recomputes from resources/examples
# on every read, and the canonical-patterns resource reads
# resources/canonical-patterns/INDEX.md. Shipped without them the server still
# starts, still lists both, and answers each with ok:false: a degradation no
# build step can notice, which is why tests/test_image_contents.py derives
# this list from the code rather than trusting the comment above it.
COPY resources/ ./resources/

USER mcp

# stdio MCP server. -u: unbuffered stdout so Glama sees JSON-RPC frames
# immediately without Python's default block buffering.
ENTRYPOINT ["python", "-u", "server.py"]
