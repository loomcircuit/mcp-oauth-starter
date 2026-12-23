'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createMcpServer } = require('../src/server');

async function startTestServer() {
  const { server, dispatcher } = createMcpServer({
    maxBodyBytes: 4096,
    tokens: [
      {
        token: 'tok_readonly_1234567890',
        subject: 'reader-bot',
        scopes: ['mcp:read'],
      },
      {
        token: 'tok_fullaccess_1234567890',
        subject: 'ops-agent',
        scopes: ['mcp:read', 'mcp:tools:call'],
      },
      {
        token: 'tok_expired_1234567890',
        subject: 'expired-bot',
        scopes: ['mcp:read', 'mcp:tools:call'],
        expiresAt: Date.now() - 1000,
      },
    ],
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    dispatcher,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('MCP Streamable-HTTP OAuth server end-to-end suite', async (t) => {
  const srv = await startTestServer();
  t.after(() => srv.close());

  await t.test('GET /healthz returns 200 without auth', async () => {
    const res = await fetch(`${srv.baseUrl}/healthz`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
  });

  await t.test('rejects missing, invalid, and expired Bearer tokens with 401', async () => {
    for (const authHeader of [undefined, 'Bearer wrong_token_0000', 'Bearer tok_expired_1234567890']) {
      const headers = { 'Content-Type': 'application/json' };
      if (authHeader) headers.Authorization = authHeader;
      const res = await fetch(`${srv.baseUrl}/mcp`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      assert.equal(res.status, 401);
      assert.match(res.headers.get('www-authenticate') || '', /Bearer realm="mcp", error="invalid_token"/);
    }
  });

  await t.test('enforces OAuth scope on tools/call (403 insufficient_scope)', async () => {
    const res = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_readonly_1234567890',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'echo_diagnostics', arguments: { message: 'hello' } },
      }),
    });
    assert.equal(res.status, 403);
    assert.match(res.headers.get('www-authenticate') || '', /error="insufficient_scope"/);
  });

  await t.test('initialize -> notifications/initialized -> tools/list -> tools/call -> DELETE session', async () => {
    const initRes = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'initialize', params: {} }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get('mcp-session-id');
    assert.ok(sessionId);
    const initData = await initRes.json();
    assert.equal(initData.result.serverInfo.name, 'mcp-oauth-starter');

    const notifRes = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
        'Mcp-Session-Id': sessionId,
      },
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    });
    assert.equal(notifRes.status, 202);

    const listRes = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_readonly_1234567890',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tools/list' }),
    });
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.equal(listData.result.tools.length, 2);

    const callRes = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
        'Mcp-Session-Id': sessionId,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'calculate_sla_window',
          arguments: { startIso: '2026-12-23T10:00:00Z', slaMinutes: 90 },
        },
      }),
    });
    assert.equal(callRes.status, 200);
    const callData = await callRes.json();
    const parsedContent = JSON.parse(callData.result.content[0].text);
    assert.equal(parsedContent.deadlineIso, '2026-12-23T11:30:00.000Z');

    const delRes = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'DELETE',
      headers: {
        Authorization: 'Bearer tok_fullaccess_1234567890',
        'Mcp-Session-Id': sessionId,
      },
    });
    assert.equal(delRes.status, 200);
    assert.equal(srv.dispatcher.hasSession(sessionId), false);
  });

  await t.test('handles malformed JSON, invalid params, unknown method, and oversized payloads', async () => {
    const badJson = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
      },
      body: '{invalid-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).error.code, -32700);

    const badParams = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 20,
        method: 'tools/call',
        params: { name: 'calculate_sla_window', arguments: { startIso: 'not-a-date', slaMinutes: 15 } },
      }),
    });
    assert.equal((await badParams.json()).error.code, -32602);

    const unknownMethod = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 21, method: 'resources/unknown' }),
    });
    assert.equal((await unknownMethod.json()).error.code, -32601);

    const huge = await fetch(`${srv.baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer tok_fullaccess_1234567890',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 22, method: 'ping', pad: 'x'.repeat(5000) }),
    });
    assert.equal(huge.status, 413);
  });
});
