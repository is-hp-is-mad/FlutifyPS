'use strict';

const http2 = require('node:http2');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { PassThrough } = require('node:stream');

const H2_FORBIDDEN_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'te',
]);

function authorityFor(host, port) {
  const formatted = net.isIP(host) === 6 ? `[${host}]` : host;
  return port !== 443 ? `${formatted}:${port}` : formatted;
}

function buildH2Headers(method, authority, upstreamPath, headers = {}) {
  const out = {
    ':method': method || 'GET',
    ':scheme': 'https',
    ':authority': authority,
    ':path': upstreamPath || '/',
  };
  for (const [rawKey, value] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (key.startsWith(':') || H2_FORBIDDEN_HEADERS.has(key)) continue;
    if (value === undefined) continue;
    out[key] = value;
  }
  return out;
}

function stripPseudoHeaders(headers = {}) {
  const out = {};
  for (const [rawKey, value] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (key.startsWith(':')) continue;
    out[key] = value;
  }
  return out;
}

/**
 * HTTP/2-first upstream client with ALPN fallback to HTTP/1.1.
 * Uses the existing connectEgress callback so direct, HTTP CONNECT, and SOCKS5
 * egress proxies all negotiate h2/http1.1 identically.
 */
function createUpstreamClient({
  connectEgress,
  http1Agent,
  timeout = 30000,
  streamIdleMs = 120000,
  rejectUnauthorized = true,
  minVersion = 'TLSv1.2',
  maxIdleMs = 90000,
  maxSessions = 64,
} = {}) {
  /** @type {Map<string, { session: http2.ClientHttp2Session, lastUsed: number }>} */
  const h2Pool = new Map();
  /** @type {Map<string, Promise<{ protocol: 'h2' | 'http/1.1', session?: http2.ClientHttp2Session, socket?: tls.TLSSocket }>>} */
  const inflight = new Map();
  /** @type {Set<string>} */
  const h1Origins = new Set();
  let destroyed = false;

  const pruneTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of h2Pool) {
      if (entry.session.closed || entry.session.destroyed || now - entry.lastUsed > maxIdleMs) {
        h2Pool.delete(key);
        try { entry.session.close(); } catch (_) { }
      }
    }
  }, Math.min(30000, Math.max(5000, Math.floor(maxIdleMs / 2))));
  pruneTimer.unref();

  function evictH2(key, session) {
    const current = h2Pool.get(key);
    if (current && (!session || current.session === session)) h2Pool.delete(key);
  }

  function storeH2(key, session) {
    if (destroyed || session.closed || session.destroyed) return;
    if (h2Pool.size >= maxSessions && !h2Pool.has(key)) {
      let oldestKey = null;
      let oldestTime = Infinity;
      for (const [k, v] of h2Pool) {
        if (v.lastUsed < oldestTime) { oldestTime = v.lastUsed; oldestKey = k; }
      }
      if (oldestKey) {
        const old = h2Pool.get(oldestKey);
        h2Pool.delete(oldestKey);
        try { old?.session.close(); } catch (_) { }
      }
    }
    h2Pool.set(key, { session, lastUsed: Date.now() });
    const drop = () => evictH2(key, session);
    session.once('close', drop);
    session.once('error', drop);
    session.once('goaway', drop);
  }

  function getCachedH2(key) {
    const entry = h2Pool.get(key);
    if (!entry) return null;
    if (entry.session.closed || entry.session.destroyed) {
      h2Pool.delete(key);
      return null;
    }
    entry.lastUsed = Date.now();
    return entry.session;
  }

  function connectTls(host, port) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let tlsSock = null;
      const done = (err, sock) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) {
          try { sock?.destroy(); } catch (_) { }
          try { tlsSock?.destroy(); } catch (_) { }
          return reject(err);
        }
        resolve(sock);
      };
      const timer = setTimeout(() => done(new Error('Upstream TLS handshake timeout')), timeout);
      const pending = connectEgress(host, port, (err, raw) => {
        if (err) return done(err);
        if (settled || destroyed) return done(new Error('Upstream aborted'), raw);
        tlsSock = tls.connect({
          socket: raw,
          servername: net.isIP(host) ? undefined : host,
          rejectUnauthorized,
          minVersion,
          ALPNProtocols: ['h2', 'http/1.1'],
        });
        tlsSock.once('secureConnect', () => done(null, tlsSock));
        tlsSock.once('error', e => done(e, tlsSock));
        tlsSock.once('close', () => done(new Error('Upstream TLS closed during handshake'), tlsSock));
      });
      if (pending && typeof pending.destroy === 'function') {
        timer.unref?.();
      }
    });
  }

  async function acquireTransport(host, port) {
    const key = `${host}:${port}`;
    const cached = getCachedH2(key);
    if (cached) return { protocol: 'h2', session: cached };
    if (h1Origins.has(key)) return { protocol: 'http/1.1' };

    const existing = inflight.get(key);
    if (existing) return existing;

    const promise = (async () => {
      const tlsSock = await connectTls(host, port);
      if (tlsSock.alpnProtocol === 'h2') {
        const authority = `https://${authorityFor(host, port)}`;
        const session = http2.connect(authority, {
          createConnection: () => tlsSock,
        });
        session.on('error', () => { });
        session.setTimeout(maxIdleMs, () => {
          evictH2(key, session);
          try { session.close(); } catch (_) { }
        });
        storeH2(key, session);
        return { protocol: 'h2', session };
      }
      h1Origins.add(key);
      return { protocol: 'http/1.1', socket: tlsSock };
    })();

    inflight.set(key, promise);
    try {
      const res = await promise;
      return res;
    } finally {
      inflight.delete(key);
    }
  }

  function request(opts, onResponse) {
    const body = new PassThrough({ autoDestroy: false });
    let underlying = null;
    let clientDestroyed = false;
    let timeoutTimer = null;

    const fail = err => {
      if (clientDestroyed) return;
      clientDestroyed = true;
      if (timeoutTimer) { clearTimeout(timeoutTimer); timeoutTimer = null; }
      try { underlying?.destroy?.(); } catch (_) { }
      try { body.destroy(); } catch (_) { }
      if (typeof body.emit === 'function') {
        // Emit after listeners can be attached if failing synchronously.
        body.emit('error', err instanceof Error ? err : new Error(String(err)));
      }
    };

    const armTimeout = ms => {
      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (!ms || ms <= 0) return;
      timeoutTimer = setTimeout(() => fail(new Error('upstream timeout')), ms);
      timeoutTimer.unref?.();
    };
    armTimeout(opts.timeout || timeout);

    const origDestroy = body.destroy.bind(body);
    body.destroy = err => {
      if (clientDestroyed) return body;
      clientDestroyed = true;
      if (timeoutTimer) { clearTimeout(timeoutTimer); timeoutTimer = null; }
      try { underlying?.destroy?.(); } catch (_) { }
      try { origDestroy(); } catch (_) { }
      if (err) body.emit('error', err instanceof Error ? err : new Error(String(err)));
      return body;
    };

    const host = opts.hostname;
    const port = Number(opts.port) || 443;
    const method = opts.method || 'GET';
    const upstreamPath = opts.path || '/';
    const authority = authorityFor(host, port);

    const sendHttp1 = socket => {
      if (clientDestroyed || destroyed) {
        try { socket?.destroy(); } catch (_) { }
        return;
      }
      const h1Opts = {
        hostname: host,
        port,
        path: upstreamPath,
        method,
        headers: opts.headers,
        agent: socket ? false : http1Agent,
        ...(net.isIP(host) ? {} : { servername: host }),
        rejectUnauthorized,
        timeout: opts.timeout || timeout,
        ...(socket ? { createConnection: () => socket } : {}),
      };
      const h1Req = https.request(h1Opts, upRes => {
        if (timeoutTimer) { clearTimeout(timeoutTimer); timeoutTimer = null; }
        if (upRes.socket) upRes.socket.setTimeout(streamIdleMs);
        if (typeof onResponse === 'function') onResponse(upRes);
      });
      underlying = h1Req;
      h1Req.on('timeout', () => h1Req.destroy(new Error('upstream timeout')));
      h1Req.on('error', err => fail(err));
      body.pipe(h1Req);
    };

    const sendHttp2 = session => {
      if (clientDestroyed || destroyed) return;
      const h2Headers = buildH2Headers(method, authority, upstreamPath, opts.headers);
      let h2Req;
      try {
        h2Req = session.request(h2Headers);
      } catch (err) {
        evictH2(`${host}:${port}`, session);
        return fail(err);
      }
      underlying = h2Req;
      h2Req.setTimeout(opts.timeout || timeout, () => h2Req.close(http2.constants.NGHTTP2_CANCEL));
      h2Req.on('error', err => fail(err));
      h2Req.on('response', respHeaders => {
        if (timeoutTimer) { clearTimeout(timeoutTimer); timeoutTimer = null; }
        if (clientDestroyed) {
          try { h2Req.close(); } catch (_) { }
          return;
        }
        h2Req.setTimeout(streamIdleMs, () => h2Req.close(http2.constants.NGHTTP2_CANCEL));
        const statusCode = Number(respHeaders[':status'] || 502);
        h2Req.statusCode = statusCode;
        h2Req.headers = stripPseudoHeaders(respHeaders);
        h2Req.httpVersion = '2.0';
        h2Req.socket = { setTimeout() {}, destroy() { try { h2Req.close(); } catch (_) { } } };
        if (typeof onResponse === 'function') onResponse(h2Req);
      });
      body.pipe(h2Req);
    };

    // Only reuse cached h2 / known h1 immediately; otherwise negotiate ALPN.
    const cached = getCachedH2(`${host}:${port}`);
    if (cached) {
      sendHttp2(cached);
    } else if (h1Origins.has(`${host}:${port}`)) {
      sendHttp1(null);
    } else {
      acquireTransport(host, port).then(
        transport => {
          if (transport.protocol === 'h2') sendHttp2(transport.session);
          else sendHttp1(transport.socket);
        },
        err => fail(err)
      );
    }

    return body;
  }

  function destroy() {
    destroyed = true;
    clearInterval(pruneTimer);
    for (const [, entry] of h2Pool) {
      try { entry.session.destroy(); } catch (_) { }
    }
    h2Pool.clear();
  }

  return { request, destroy, _h2Pool: h2Pool, _h1Origins: h1Origins };
}

module.exports = { createUpstreamClient, buildH2Headers, stripPseudoHeaders };
