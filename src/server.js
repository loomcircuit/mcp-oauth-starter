'use strict';

const http = require('node:http');
const { createBearerAuthenticator } = require('./auth');
const { createMcpDispatcher, jsonRpcError } = require('./mcp');

const DEFAULT_MAX_BODY_BYTES = 64 * 1024;

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        const err = new Error('Payload too large');
        err.code = 'PAYLOAD_TOO_LARGE';
        req.resume();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = payload === null ? '' : JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(body);
}

function createMcpServer(options = {}) {
  const maxBodyBytes = options.maxBodyBytes || DEFAULT_MAX_BODY_BYTES;
  const tokens = options.tokens || [
    {
      token: process.env.MCP_BEARER_TOKEN || 'demo_readwrite_token_123456',
      subject: 'demo-service',
      scopes: ['mcp:read', 'mcp:tools:call'],
    },
  ];
  const authenticate = createBearerAuthenticator(tokens);
  const dispatcher = createMcpDispatcher(options);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/healthz') {
      sendJson(res, 200, { ok: true, service: 'mcp-oauth-starter' });
      return;
    }

    if (url.pathname !== '/mcp') {
      sendJson(res, 404, { error: 'Not Found' });
      return;
    }

    if (req.method === 'DELETE') {
      const auth = authenticate(req.headers.authorization, ['mcp:read']);
      if (!auth.ok) {
        sendJson(
          res,
          auth.status,
          { error: auth.error, error_description: auth.description },
          { 'WWW-Authenticate': auth.wwwAuthenticate }
        );
        return;
      }
      const sessionId = req.headers['mcp-session-id'];
      const closed = dispatcher.closeSession(sessionId);
      sendJson(res, closed ? 200 : 404, { closed, sessionId: sessionId || null });
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { Allow: 'POST, DELETE', 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Method Not Allowed' }));
      return;
    }

    // Authenticate token presence before reading body
    const baseAuth = authenticate(req.headers.authorization, []);
    if (!baseAuth.ok) {
      sendJson(
        res,
        baseAuth.status,
        { error: baseAuth.error, error_description: baseAuth.description },
        { 'WWW-Authenticate': baseAuth.wwwAuthenticate }
      );
      return;
    }

    let rawBody;
    try {
      rawBody = await readRequestBody(req, maxBodyBytes);
    } catch (err) {
      if (err.code === 'PAYLOAD_TOO_LARGE') {
        sendJson(res, 413, jsonRpcError(null, -32600, 'Request payload exceeds size limit'));
        return;
      }
      sendJson(res, 400, jsonRpcError(null, -32700, 'Failed to read request body'));
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, jsonRpcError(null, -32700, 'Parse error: invalid JSON'));
      return;
    }

    const method = parsed && typeof parsed.method === 'string' ? parsed.method : '';
    const requiredScopes = dispatcher.requiredScopesForMethod(method);
    const scopeAuth = authenticate(req.headers.authorization, requiredScopes);
    if (!scopeAuth.ok) {
      sendJson(
        res,
        scopeAuth.status,
        { error: scopeAuth.error, error_description: scopeAuth.description },
        { 'WWW-Authenticate': scopeAuth.wwwAuthenticate }
      );
      return;
    }

    const result = dispatcher.handleRpc(parsed, {
      principal: scopeAuth.principal,
      sessionId: req.headers['mcp-session-id'],
    });

    if (result.status === 202) {
      res.writeHead(202, { 'Cache-Control': 'no-store', ...(result.headers || {}) });
      res.end();
      return;
    }

    sendJson(res, result.status, result.body, result.headers || {});
  });

  return { server, dispatcher };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3333);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createMcpServer();
  server.listen(port, host, () => {
    console.log(`mcp-oauth-starter listening on http://${host}:${port}/mcp`);
  });
}

module.exports = { createMcpServer };
