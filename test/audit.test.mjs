import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { auditMcpEndpoint, evaluateThresholds, extractJsonRpcPayload, measureToolList } from '../src/audit.mjs';

test('extractJsonRpcPayload parses both JSON and SSE responses', () => {
  const json = extractJsonRpcPayload('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}', 'application/json');
  assert.equal(json.result.protocolVersion, '2025-11-25');

  const sse = extractJsonRpcPayload('event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n\n', 'text/event-stream');
  assert.deepEqual(sse.result.tools, []);
});

test('measureToolList computes deterministic token estimates and annotation counts', () => {
  const m = measureToolList([
    {
      name: 'query_docs',
      description: 'Fetch verified library docs.',
      inputSchema: { properties: { libraryId: { type: 'string' }, query: { type: 'string' } }, required: ['libraryId'] },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    {
      name: 'delete_index',
      description: 'Remove an index permanently.',
      inputSchema: { properties: { id: { type: 'string' } }, required: ['id'] },
    },
  ]);
  assert.equal(m.toolCount, 2);
  assert.ok(m.totalEstimatedTokens > 0);
  assert.equal(m.missingAnnotationsCount, 1);
  assert.equal(m.nonReadOnlyCount, 1);
});

test('auditMcpEndpoint inspects live mock Streamable HTTP server, OAuth discovery, and CORS', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/.well-known/oauth-protected-resource') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ resource: 'http://127.0.0.1/mcp', authorization_servers: [`http://127.0.0.1:${server.address().port}`] }));
      return;
    }
    if (req.url === '/.well-known/oauth-authorization-server') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        code_challenge_methods_supported: ['S256'],
        registration_endpoint: 'http://127.0.0.1/register',
      }));
      return;
    }
    if (req.url === '/mcp' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        const rpc = JSON.parse(body);
        if (rpc.method === 'initialize') {
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            'Mcp-Session-Id': 'sess-123',
          });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { protocolVersion: '2025-11-25' } }));
          return;
        }
        if (rpc.method === 'tools/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              tools: [
                { name: 'search', description: 'Search docs', inputSchema: { properties: { q: { type: 'string' } }, required: ['q'] } },
              ],
            },
          }));
          return;
        }
        res.writeHead(400).end();
      });
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const report = await auditMcpEndpoint(`http://127.0.0.1:${port}/mcp`);
    assert.equal(report.status, 'pass');
    assert.equal(report.httpStatus, 200);
    assert.equal(report.schema.toolCount, 1);
    assert.equal(report.cors.wildcardAllowOrigin, true);
    assert.equal(report.oauth.protectedResourceFound, true);
    assert.equal(report.oauth.supportsPkceS256, true);
    assert.equal(report.oauth.supportsDcr, true);

    const strictGate = evaluateThresholds(report, { maxTokens: 1000, failOnWildcardCors: true });
    assert.equal(strictGate.ok, false);
    assert.match(strictGate.failures[0], /CORS/);

    const budgetGate = evaluateThresholds(report, { maxTokens: 5 });
    assert.equal(budgetGate.ok, false);
    assert.match(budgetGate.failures[0], /--max-tokens/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
