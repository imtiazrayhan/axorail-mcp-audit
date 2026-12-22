#!/usr/bin/env node
import { auditMcpEndpoint, evaluateThresholds } from '../src/audit.mjs';

function usage() {
  console.log(`axorail-mcp-audit — Read-only MCP schema, OAuth 2.1, and CORS/Origin checker

Usage:
  npx axorail-mcp-audit <endpoint-url> [options]

Options:
  --json                  Output raw JSON report
  --max-tokens <n>        Exit 1 if estimated tool metadata tokens exceed <n>
  --fail-on-wildcard-cors Exit 1 if Access-Control-Allow-Origin is * or reflects untrusted Origin
  --timeout <ms>          Request timeout in milliseconds (default: 12000)
  -h, --help              Show this help

Reference benchmarks & methodology:
  https://axorail.com/methodology/
  https://axorail.com/guides/mcp-tool-schema-token-budget/
  https://axorail.com/security/mcp-oauth-discovery-audit/`);
}

async function main() {
  const args = process.argv.slice(2);
  if (!args.length || args.includes('-h') || args.includes('--help')) {
    usage();
    process.exit(args.length ? 0 : 1);
  }

  const endpoint = args.find((a) => !a.startsWith('-'));
  if (!endpoint) {
    console.error('Error: missing <endpoint-url>');
    process.exit(1);
  }

  const asJson = args.includes('--json');
  const failOnWildcardCors = args.includes('--fail-on-wildcard-cors');
  const flagVal = (flag) => {
    const idx = args.indexOf(flag);
    return idx >= 0 ? args[idx + 1] : null;
  };
  const maxTokensRaw = flagVal('--max-tokens');
  const maxTokens = maxTokensRaw !== null ? Number(maxTokensRaw) : null;
  const timeoutMs = Number(flagVal('--timeout') ?? 12_000);

  const report = await auditMcpEndpoint(endpoint, { timeoutMs });
  const gate = evaluateThresholds(report, { maxTokens, failOnWildcardCors });

  if (asJson) {
    console.log(JSON.stringify({ ...report, gate }, null, 2));
  } else {
    console.log(`Axorail MCP Audit — ${report.endpoint}`);
    console.log(`Status:   ${report.status} (HTTP ${report.httpStatus ?? 'n/a'}, ${report.responseMs} ms)`);
    if (report.protocolVersion) console.log(`Protocol: ${report.protocolVersion}`);
    if (report.schema) {
      console.log(
        `Schema:   ${report.schema.toolCount} tools · ${report.schema.totalBytes} bytes · ~${report.schema.totalEstimatedTokens} est. tokens`
      );
      console.log(
        `Hints:    ${report.schema.toolCount - report.schema.missingAnnotationsCount}/${report.schema.toolCount} tools declare annotations`
      );
    }
    console.log(
      `OAuth:    RFC9728=${report.oauth.protectedResourceFound ? 'yes' : 'no'} · RFC8414=${report.oauth.authorizationServerFound ? 'yes' : 'no'} · PKCE(S256)=${report.oauth.supportsPkceS256 ?? 'n/a'} · DCR=${report.oauth.supportsDcr ?? 'n/a'}`
    );
    console.log(`CORS:     ACAO=${report.cors.allowOrigin ?? 'none'}`);
    if (report.warnings.length) {
      console.log('\nWarnings:');
      for (const w of report.warnings) console.log(`  - ${w}`);
    }
    if (!gate.ok) {
      console.log('\nGate failures:');
      for (const f of gate.failures) console.log(`  x ${f}`);
    }
    console.log('\nCompare against 5,350 public endpoints: https://axorail.com/guides/mcp-tool-schema-token-budget/');
  }

  process.exit(gate.ok ? 0 : 1);
}

main().catch((err) => {
  console.error(err?.message || err);
  process.exit(1);
});
