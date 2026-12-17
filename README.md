# SpecCinch Multi-Protocol API Contract Gate Action

[![CI](https://github.com/PastLiiight/speccinch-contract-gate-action/actions/workflows/ci.yml/badge.svg)](https://github.com/PastLiiight/speccinch-contract-gate-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-181818.svg)](LICENSE)

100% offline, zero-dependency GitHub Action performing true Git `base-vs-head` structural breaking-change detection across **OpenAPI 3, Protobuf/gRPC, GraphQL, AsyncAPI, JSON Schema/Avro, and exported TypeScript DTOs**—reporting cleanly to **GitHub Job Summary** (with Consumer Blast-Radius Matrix & SemVer recommendation) and **SARIF 2.1.0** with **zero PR comment spam**.

## Usage

```yaml
name: API Contract Compatibility Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  speccinch-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Audit API & Schema breaking changes
        uses: PastLiiight/speccinch-contract-gate-action@v1.0.0
        with:
          mode: diff
          sarif-file: speccinch.sarif.json
          fail-on-critical: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: speccinch.sarif.json
```

## Catch Breaking Drift Before `git push` (IDE + Zero-Port MCP)

Install **[SpecCinch for JetBrains IDEs (#37460)](https://plugins.jetbrains.com/plugin/37460-speccinch--api-contract-breaking-change-gate--mcp)** for real-time Commit Dialog blocking, Expand-Deprecate migration rewrites, and a bundled zero-port `stdio` MCP server for Claude Code, Cursor, and Codex, or configure our full 7-gate suite via [`PastLiiight/local-precommit-mcp-gates`](https://github.com/PastLiiight/local-precommit-mcp-gates).

## License

MIT — Copyright (c) 2026 [Past Light](https://pastlight.dev)
