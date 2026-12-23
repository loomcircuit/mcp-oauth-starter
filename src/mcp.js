'use strict';

const crypto = require('node:crypto');

const PROTOCOL_VERSION = '2025-03-26';

const METHOD_SCOPES = {
  initialize: ['mcp:read'],
  'notifications/initialized': ['mcp:read'],
  ping: ['mcp:read'],
  'tools/list': ['mcp:read'],
  'tools/call': ['mcp:tools:call'],
};

const BUILTIN_TOOLS = [
  {
    name: 'echo_diagnostics',
    description: 'Echoes a text payload alongside authenticated principal metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        message: { type: 'string', minLength: 1, maxLength: 500 },
      },
      required: ['message'],
      additionalProperties: false,
    },
    handler(args, context) {
      if (!args || typeof args.message !== 'string' || args.message.trim().length === 0) {
        return { invalidParams: 'Argument "message" must be a non-empty string.' };
      }
      if (args.message.length > 500) {
        return { invalidParams: 'Argument "message" exceeds 500 characters.' };
      }
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              echo: args.message,
              subject: context.principal.subject,
              sessionId: context.sessionId || null,
            }),
          },
        ],
      };
    },
  },
  {
    name: 'calculate_sla_window',
    description: 'Computes an ISO-8601 deadline given a start timestamp and response SLA in minutes.',
    inputSchema: {
      type: 'object',
      properties: {
        startIso: { type: 'string' },
        slaMinutes: { type: 'number', minimum: 1, maximum: 43200 },
      },
      required: ['startIso', 'slaMinutes'],
      additionalProperties: false,
    },
    handler(args) {
      if (!args || typeof args.startIso !== 'string' || typeof args.slaMinutes !== 'number') {
        return { invalidParams: 'Arguments "startIso" (string) and "slaMinutes" (number) are required.' };
      }
      if (!Number.isFinite(args.slaMinutes) || args.slaMinutes < 1 || args.slaMinutes > 43200) {
        return { invalidParams: 'Argument "slaMinutes" must be between 1 and 43200.' };
      }
      const startMs = Date.parse(args.startIso);
      if (Number.isNaN(startMs)) {
        return { invalidParams: 'Argument "startIso" must be a valid ISO-8601 timestamp.' };
      }
      const deadlineIso = new Date(startMs + args.slaMinutes * 60 * 1000).toISOString();
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({
              startIso: new Date(startMs).toISOString(),
              slaMinutes: args.slaMinutes,
              deadlineIso,
            }),
          },
        ],
      };
    },
  },
];

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return {
    jsonrpc: '2.0',
    id: id === undefined ? null : id,
    error: err,
  };
}

function jsonRpcResult(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

function hasUnsafeKeys(obj) {
  if (!obj || typeof obj !== 'object') return false;
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return true;
    }
    if (typeof obj[key] === 'object' && obj[key] !== null && hasUnsafeKeys(obj[key])) {
      return true;
    }
  }
  return false;
}

function createMcpDispatcher(options = {}) {
  const serverName = options.serverName || 'mcp-oauth-starter';
  const serverVersion = options.serverVersion || '1.0.0';
  const tools = new Map();
  for (const tool of options.tools || BUILTIN_TOOLS) {
    tools.set(tool.name, tool);
  }
  const sessions = new Map();

  function requiredScopesForMethod(method) {
    return METHOD_SCOPES[method] || ['mcp:read'];
  }

  function closeSession(sessionId) {
    if (!sessionId) return false;
    return sessions.delete(sessionId);
  }

  function handleRpc(payload, context) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return { status: 400, body: jsonRpcError(null, -32600, 'Invalid JSON-RPC request object') };
    }
    if (hasUnsafeKeys(payload)) {
      return { status: 400, body: jsonRpcError(payload.id ?? null, -32600, 'Unsafe key in JSON-RPC payload') };
    }
    if (payload.jsonrpc !== '2.0' || typeof payload.method !== 'string') {
      return { status: 400, body: jsonRpcError(payload.id ?? null, -32600, 'Invalid JSON-RPC 2.0 envelope') };
    }

    const { id, method, params } = payload;

    if (method === 'notifications/initialized') {
      return { status: 202, body: null };
    }

    if (method === 'initialize') {
      const sessionId = crypto.randomUUID();
      sessions.set(sessionId, {
        subject: context.principal.subject,
        createdAt: Date.now(),
      });
      return {
        status: 200,
        headers: { 'Mcp-Session-Id': sessionId },
        body: jsonRpcResult(id, {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: serverName,
            version: serverVersion,
          },
        }),
      };
    }

    if (method === 'ping') {
      return { status: 200, body: jsonRpcResult(id, {}) };
    }

    if (method === 'tools/list') {
      const list = Array.from(tools.values()).map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema,
      }));
      return { status: 200, body: jsonRpcResult(id, { tools: list }) };
    }

    if (method === 'tools/call') {
      if (!params || typeof params !== 'object' || typeof params.name !== 'string') {
        return {
          status: 200,
          body: jsonRpcError(id, -32602, 'Invalid params: "name" string is required'),
        };
      }
      const tool = tools.get(params.name);
      if (!tool) {
        return {
          status: 200,
          body: jsonRpcError(id, -32601, `Unknown tool: ${params.name}`),
        };
      }
      const outcome = tool.handler(params.arguments || {}, {
        principal: context.principal,
        sessionId: context.sessionId,
      });
      if (outcome && outcome.invalidParams) {
        return {
          status: 200,
          body: jsonRpcError(id, -32602, outcome.invalidParams),
        };
      }
      return {
        status: 200,
        body: jsonRpcResult(id, {
          content: outcome.content,
          isError: Boolean(outcome.isError),
        }),
      };
    }

    return {
      status: 200,
      body: jsonRpcError(id, -32601, `Method not found: ${method}`),
    };
  }

  return {
    requiredScopesForMethod,
    handleRpc,
    closeSession,
    hasSession: (id) => sessions.has(id),
  };
}

module.exports = {
  PROTOCOL_VERSION,
  createMcpDispatcher,
  jsonRpcError,
};
