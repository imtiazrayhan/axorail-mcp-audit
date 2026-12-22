/**
 * Read-only remote MCP endpoint auditor (zero runtime dependencies, Node 20+).
 *
 * Checks:
 *  1. Streamable HTTP MCP `initialize` + `tools/list` schema token footprint (~4 bytes/token
 *     over top-level tool metadata, matching https://axorail.com/guides/mcp-tool-schema-token-budget/)
 *  2. Tool annotation coverage (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`)
 *  3. OAuth 2.1 discovery (RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata, PKCE S256, DCR)
 *  4. HTTP CORS / untrusted `Origin` validation safety
 */

const PROTOCOL_VERSION = '2025-11-25';
const USER_AGENT = 'axorail-mcp-audit/0.1.0 (+https://axorail.com/methodology/)';

function safeJsonParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Parse either application/json or text/event-stream (first JSON-RPC payload). */
export function extractJsonRpcPayload(text, contentType = '') {
  if (/text\/event-stream/i.test(contentType) || /^data:/m.test(text)) {
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      if (line.startsWith('data:')) {
        const parsed = safeJsonParse(line.slice(5).trim());
        if (parsed && typeof parsed === 'object') return parsed;
      }
    }
  }
  return safeJsonParse(text);
}

/** Estimate top-level metadata bytes & tokens (~4 bytes per token). */
export function measureToolList(tools = []) {
  const perTool = tools.map((tool) => {
    const name = String(tool?.name ?? '');
    const description = String(tool?.description ?? '');
    const schemaProps = tool?.inputSchema?.properties ?? {};
    const required = Array.isArray(tool?.inputSchema?.required) ? tool.inputSchema.required : [];
    const topLevelObj = {
      name,
      description,
      inputSchemaKeys: Object.keys(schemaProps),
      required,
    };
    const bytes = Buffer.byteLength(JSON.stringify(topLevelObj), 'utf8');
    const estimatedTokens = Math.ceil(bytes / 4);
    const ann = tool?.annotations ?? {};
    const hasReadOnly = typeof ann.readOnlyHint === 'boolean';
    const hasDestructive = typeof ann.destructiveHint === 'boolean';
    const hasIdempotent = typeof ann.idempotentHint === 'boolean';
    const hasOpenWorld = typeof ann.openWorldHint === 'boolean';
    return {
      name,
      bytes,
      estimatedTokens,
      paramCount: Object.keys(schemaProps).length,
      annotations: {
        present: hasReadOnly || hasDestructive || hasIdempotent || hasOpenWorld,
        readOnlyHint: hasReadOnly ? ann.readOnlyHint : null,
        destructiveHint: hasDestructive ? ann.destructiveHint : null,
        idempotentHint: hasIdempotent ? ann.idempotentHint : null,
        openWorldHint: hasOpenWorld ? ann.openWorldHint : null,
      },
    };
  });

  const totalBytes = perTool.reduce((sum, t) => sum + t.bytes, 0);
  const totalEstimatedTokens = Math.ceil(totalBytes / 4);
  const missingAnnotationsCount = perTool.filter((t) => !t.annotations.present).length;
  const nonReadOnlyCount = perTool.filter((t) => t.annotations.readOnlyHint !== true).length;
  const largestTools = [...perTool].sort((a, b) => b.estimatedTokens - a.estimatedTokens).slice(0, 5);

  return {
    toolCount: perTool.length,
    totalBytes,
    totalEstimatedTokens,
    missingAnnotationsCount,
    nonReadOnlyCount,
    largestTools,
    tools: perTool,
  };
}

async function fetchJsonSafe(url, fetchImpl, timeoutMs) {
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { Accept: 'application/json', 'User-Agent': USER_AGENT },
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, json: safeJsonParse(text) };
  } catch (err) {
    return { ok: false, status: 0, error: err?.message || 'fetch_error', json: null };
  }
}

export async function auditMcpEndpoint(endpointUrl, options = {}) {
  const {
    timeoutMs = 12_000,
    fetchImpl = fetch,
    untrustedOrigin = 'https://untrusted.example',
  } = options;

  const parsed = new URL(endpointUrl);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Endpoint URL must use http:// or https://');
  }

  const startedAt = Date.now();
  const report = {
    endpoint: parsed.href,
    checkedAt: new Date().toISOString(),
    httpStatus: null,
    responseMs: null,
    status: 'fail',
    protocolVersion: null,
    cors: {
      allowOrigin: null,
      wildcardAllowOrigin: false,
      reflectedUntrustedOrigin: false,
      allowCredentials: false,
    },
    oauth: {
      wwwAuthenticate: null,
      protectedResourceUrl: null,
      protectedResourceFound: false,
      authorizationServerUrl: null,
      authorizationServerFound: false,
      supportsPkceS256: null,
      supportsDcr: null,
    },
    schema: null,
    warnings: [],
    errors: [],
  };

  // 1. Probe MCP `initialize` with an untrusted Origin header to detect CORS/Origin exposure
  let sessionId = null;
  let initResponse = null;
  try {
    initResponse = await fetchImpl(parsed.href, {
      method: 'POST',
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': PROTOCOL_VERSION,
        Origin: untrustedOrigin,
        'User-Agent': USER_AGENT,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: 'axorail-mcp-audit', version: '0.1.0' },
        },
      }),
    });
  } catch (err) {
    report.errors.push(`initialize failed: ${err?.message || 'network error'}`);
    report.responseMs = Date.now() - startedAt;
    return report;
  }

  report.httpStatus = initResponse.status;
  report.responseMs = Date.now() - startedAt;

  const acao = initResponse.headers.get('access-control-allow-origin');
  const acac = initResponse.headers.get('access-control-allow-credentials');
  report.cors.allowOrigin = acao;
  report.cors.wildcardAllowOrigin = acao === '*';
  report.cors.reflectedUntrustedOrigin = acao === untrustedOrigin;
  report.cors.allowCredentials = /^true$/i.test(acac || '');

  if (report.cors.wildcardAllowOrigin) {
    report.warnings.push('Wildcard Access-Control-Allow-Origin: * returned on MCP endpoint.');
  }
  if (report.cors.reflectedUntrustedOrigin) {
    report.warnings.push(`Endpoint reflected untrusted Origin (${untrustedOrigin}) in Access-Control-Allow-Origin.`);
  }

  const wwwAuth = initResponse.headers.get('www-authenticate');
  if (wwwAuth) report.oauth.wwwAuthenticate = wwwAuth;

  if (initResponse.status === 401 || initResponse.status === 403) {
    report.status = 'auth-required';
    await initResponse.text().catch(() => '');
  } else if (initResponse.status >= 200 && initResponse.status < 300) {
    sessionId = initResponse.headers.get('mcp-session-id');
    const bodyText = await initResponse.text();
    const initJson = extractJsonRpcPayload(bodyText, initResponse.headers.get('content-type') || '');
    report.protocolVersion = initJson?.result?.protocolVersion ?? null;
    report.status = 'pass';

    // 2. Request first page of `tools/list`
    try {
      const headers = {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': report.protocolVersion || PROTOCOL_VERSION,
        'User-Agent': USER_AGENT,
      };
      if (sessionId) headers['Mcp-Session-Id'] = sessionId;
      const listRes = await fetchImpl(parsed.href, {
        method: 'POST',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      });
      if (listRes.ok) {
        const listText = await listRes.text();
        const listJson = extractJsonRpcPayload(listText, listRes.headers.get('content-type') || '');
        const tools = listJson?.result?.tools;
        if (Array.isArray(tools)) {
          report.schema = measureToolList(tools);
          if (report.schema.totalEstimatedTokens > 4000) {
            report.warnings.push(`High first-page tool metadata footprint (~${report.schema.totalEstimatedTokens} estimated tokens).`);
          }
          if (report.schema.toolCount > 0 && report.schema.missingAnnotationsCount === report.schema.toolCount) {
            report.warnings.push('No MCP tool annotations (readOnlyHint/destructiveHint) declared on any tool.');
          }
        }
      }
    } catch (err) {
      report.warnings.push(`tools/list skipped: ${err?.message || 'network error'}`);
    }
  } else {
    await initResponse.text().catch(() => '');
    report.errors.push(`Unexpected HTTP ${initResponse.status} from initialize`);
  }

  // 3. RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata
  const origin = parsed.origin;
  let prmUrl = `${origin}/.well-known/oauth-protected-resource`;
  if (wwwAuth) {
    const m = wwwAuth.match(/resource_metadata="([^"]+)"/i);
    if (m) prmUrl = m[1];
  }
  const prm = await fetchJsonSafe(prmUrl, fetchImpl, timeoutMs);
  if (prm.ok && prm.json && typeof prm.json === 'object') {
    report.oauth.protectedResourceUrl = prmUrl;
    report.oauth.protectedResourceFound = true;
    const authServers = prm.json.authorization_servers;
    const asIssuer = Array.isArray(authServers) && authServers[0] ? String(authServers[0]).replace(/\/$/, '') : origin;
    const asUrl = `${asIssuer}/.well-known/oauth-authorization-server`;
    const asRes = await fetchJsonSafe(asUrl, fetchImpl, timeoutMs);
    if (asRes.ok && asRes.json && typeof asRes.json === 'object') {
      report.oauth.authorizationServerUrl = asUrl;
      report.oauth.authorizationServerFound = true;
      const pkce = asRes.json.code_challenge_methods_supported;
      report.oauth.supportsPkceS256 = Array.isArray(pkce) ? pkce.includes('S256') : false;
      report.oauth.supportsDcr = Boolean(asRes.json.registration_endpoint);
    }
  } else {
    const fallbackAsUrl = `${origin}/.well-known/oauth-authorization-server`;
    const asRes = await fetchJsonSafe(fallbackAsUrl, fetchImpl, timeoutMs);
    if (asRes.ok && asRes.json && typeof asRes.json === 'object') {
      report.oauth.authorizationServerUrl = fallbackAsUrl;
      report.oauth.authorizationServerFound = true;
      const pkce = asRes.json.code_challenge_methods_supported;
      report.oauth.supportsPkceS256 = Array.isArray(pkce) ? pkce.includes('S256') : false;
      report.oauth.supportsDcr = Boolean(asRes.json.registration_endpoint);
    }
  }

  return report;
}

export function evaluateThresholds(report, { maxTokens = null, failOnWildcardCors = false } = {}) {
  const failures = [];
  if (report.status === 'fail') failures.push(`Endpoint unreachable or returned HTTP ${report.httpStatus ?? 'error'}`);
  if (maxTokens !== null && report.schema && report.schema.totalEstimatedTokens > maxTokens) {
    failures.push(`Estimated tool tokens (${report.schema.totalEstimatedTokens}) exceeded --max-tokens ${maxTokens}`);
  }
  if (failOnWildcardCors && (report.cors.wildcardAllowOrigin || report.cors.reflectedUntrustedOrigin)) {
    failures.push(`Unsafe CORS policy detected (${report.cors.allowOrigin})`);
  }
  return { ok: failures.length === 0, failures };
}
