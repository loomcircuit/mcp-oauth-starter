'use strict';

const crypto = require('node:crypto');

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest();
}

function constantTimeEquals(a, b) {
  const hashA = hashToken(a);
  const hashB = hashToken(b);
  return crypto.timingSafeEqual(hashA, hashB);
}

/**
 * Create a constant-time Bearer token authenticator with scope checks.
 * @param {Array<{ token: string, subject: string, scopes: string[], expiresAt?: number }>} tokenRecords
 */
function createBearerAuthenticator(tokenRecords) {
  const records = Array.isArray(tokenRecords)
    ? tokenRecords.map((rec) => ({
        tokenDigest: hashToken(rec.token),
        subject: String(rec.subject || 'client'),
        scopes: new Set(Array.isArray(rec.scopes) ? rec.scopes : []),
        expiresAt: typeof rec.expiresAt === 'number' ? rec.expiresAt : null,
      }))
    : [];

  return function authenticate(authHeader, requiredScopes = []) {
    if (!authHeader || typeof authHeader !== 'string') {
      return {
        ok: false,
        status: 401,
        error: 'invalid_token',
        description: 'Missing Authorization header',
        wwwAuthenticate: 'Bearer realm="mcp", error="invalid_token", error_description="Missing bearer token"',
      };
    }

    const match = /^Bearer\s+([A-Za-z0-9._~+/=-]{8,})$/.exec(authHeader.trim());
    if (!match) {
      return {
        ok: false,
        status: 401,
        error: 'invalid_token',
        description: 'Malformed Authorization header',
        wwwAuthenticate: 'Bearer realm="mcp", error="invalid_token", error_description="Malformed bearer token"',
      };
    }

    const incomingDigest = hashToken(match[1]);
    let matchedRecord = null;
    for (const rec of records) {
      if (crypto.timingSafeEqual(incomingDigest, rec.tokenDigest)) {
        matchedRecord = rec;
      }
    }

    if (!matchedRecord) {
      return {
        ok: false,
        status: 401,
        error: 'invalid_token',
        description: 'Token rejected',
        wwwAuthenticate: 'Bearer realm="mcp", error="invalid_token", error_description="Invalid access token"',
      };
    }

    if (matchedRecord.expiresAt !== null && Date.now() >= matchedRecord.expiresAt) {
      return {
        ok: false,
        status: 401,
        error: 'invalid_token',
        description: 'Token expired',
        wwwAuthenticate: 'Bearer realm="mcp", error="invalid_token", error_description="Access token expired"',
      };
    }

    const missingScopes = requiredScopes.filter((scope) => !matchedRecord.scopes.has(scope));
    if (missingScopes.length > 0) {
      const scopeParam = requiredScopes.join(' ');
      return {
        ok: false,
        status: 403,
        error: 'insufficient_scope',
        description: `Missing required scope(s): ${missingScopes.join(', ')}`,
        wwwAuthenticate: `Bearer realm="mcp", error="insufficient_scope", scope="${scopeParam}"`,
      };
    }

    return {
      ok: true,
      principal: {
        subject: matchedRecord.subject,
        scopes: Array.from(matchedRecord.scopes),
      },
    };
  };
}

module.exports = {
  createBearerAuthenticator,
  constantTimeEquals,
};
