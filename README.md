# axorail-mcp-audit

Zero-dependency CLI and GitHub Action for read-only protocol checks on remote **Model Context Protocol (MCP)** endpoints.

Built from the automated probe methodology behind **[Axorail](https://axorail.com/)**, the live-checked MCP server directory and agent infrastructure reference.

## What it checks

1. **Tool Schema Token Budget** — Calls Streamable HTTP `initialize` + `tools/list` and measures top-level tool metadata bytes and estimated tokens (~4 bytes/token). Compare your result against 5,350 public endpoints in [Axorail's MCP Tool Schema Token Budget Benchmark](https://axorail.com/guides/mcp-tool-schema-token-budget/).
2. **Tool Annotation Coverage** — Audits `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` declarations across every advertised tool.
3. **OAuth 2.1 Discovery (RFC 9728 & RFC 8414)** — Checks `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, PKCE (`S256`), and Dynamic Client Registration (DCR). See [OAuth discovery across 5,055 remote MCP endpoints](https://axorail.com/security/mcp-oauth-discovery-audit/).
4. **CORS & Untrusted `Origin` Safety** — Probes whether the endpoint returns wildcard `Access-Control-Allow-Origin: *` or reflects an untrusted `Origin`. See [HTTP security headers, CORS, and Origin checks across 42 MCP servers](https://axorail.com/security/mcp-http-security-headers-and-cors-audit/).

## Quick Start

```bash
npx axorail-mcp-audit https://mcp.context7.com/mcp
```

CI budget gate example:

```bash
npx axorail-mcp-audit https://your-mcp.example.com/mcp --max-tokens 2000 --fail-on-wildcard-cors --json
```

## GitHub Action

```yaml
- uses: imtiazrayhan/axorail-mcp-audit@v0.1.0
  with:
    endpoint: https://your-mcp.example.com/mcp
    max-tokens: '2000'
    fail-on-wildcard-cors: 'true'
```

## Live Server Directory & Telemetry Badges

Browse live-monitored endpoints, full verification records, and embeddable telemetry badges at **[axorail.com/servers/](https://axorail.com/servers/)** or review the probe specification at **[axorail.com/methodology/](https://axorail.com/methodology/)**.

## License

MIT
