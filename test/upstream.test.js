'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const https = require('node:https');
const http2 = require('node:http2');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { createUpstreamClient, buildH2Headers, stripPseudoHeaders } = require('../lib/upstream');

function makeTempCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'flutifyps-h2-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  const cfgPath = path.join(__dirname, '..', 'scripts', 'openssl.cnf');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-config', cfgPath,
    '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-subj', '/CN=127.0.0.1',
  ], { stdio: 'ignore' });
  return {
    dir,
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

function directConnect(host, port, cb) {
  const sock = net.connect(port, host, () => cb(null, sock));
  sock.once('error', err => cb(err));
  return sock;
}

function doRequest(client, opts, body) {
  return new Promise((resolve, reject) => {
    const req = client.request(opts, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        httpVersion: res.httpVersion,
        body: Buffer.concat(chunks),
      }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

test('buildH2Headers and stripPseudoHeaders handle pseudo and forbidden headers', () => {
  const out = buildH2Headers('POST', 'api.spotify.com', '/v1/me?x=1', {
    Host: 'api.spotify.com',
    Connection: 'keep-alive',
    'Transfer-Encoding': 'chunked',
    Authorization: 'Bearer tok',
    'App-Platform': 'WebPlayer',
    ':path': '/spoof',
  });
  assert.deepEqual(out, {
    ':method': 'POST',
    ':scheme': 'https',
    ':authority': 'api.spotify.com',
    ':path': '/v1/me?x=1',
    authorization: 'Bearer tok',
    'app-platform': 'WebPlayer',
  });
  assert.deepEqual(stripPseudoHeaders({ ':status': 200, 'Content-Type': 'application/json' }), {
    'content-type': 'application/json',
  });
});

test('upstream client negotiates HTTP/2, sends POST body, and multiplexes sessions', async t => {
  const cert = makeTempCert();
  const seenSessions = new Set();
  const server = http2.createSecureServer({ key: cert.key, cert: cert.cert, allowHTTP1: false });
  server.on('session', session => seenSessions.add(session));
  server.on('stream', (stream, headers) => {
    const chunks = [];
    stream.on('data', c => chunks.push(c));
    stream.on('end', () => {
      stream.respond({ ':status': 200, 'content-type': 'application/json' });
      stream.end(JSON.stringify({
        method: headers[':method'],
        authority: headers[':authority'],
        path: headers[':path'],
        platform: headers['app-platform'],
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;

  const client = createUpstreamClient({
    connectEgress: directConnect,
    rejectUnauthorized: false,
    timeout: 5000,
  });
  t.after(() => {
    client.destroy();
    for (const s of seenSessions) s.destroy();
    server.close();
    cert.cleanup();
  });

  const [r1, r2] = await Promise.all([
    doRequest(client, {
      hostname: '127.0.0.1',
      port,
      method: 'POST',
      path: '/v1/a',
      headers: { 'app-platform': 'WebPlayer', 'content-type': 'text/plain' },
    }, 'hello-h2'),
    doRequest(client, {
      hostname: '127.0.0.1',
      port,
      method: 'GET',
      path: '/v1/b?k=v',
      headers: { 'app-platform': 'WebPlayer' },
    }),
  ]);

  assert.equal(r1.status, 200);
  assert.equal(r1.httpVersion, '2.0');
  assert.deepEqual(JSON.parse(r1.body.toString('utf8')), {
    method: 'POST',
    authority: `127.0.0.1:${port}`,
    path: '/v1/a',
    platform: 'WebPlayer',
    body: 'hello-h2',
  });
  assert.equal(r2.status, 200);
  assert.equal(r2.httpVersion, '2.0');
  assert.equal(JSON.parse(r2.body.toString('utf8')).path, '/v1/b?k=v');
  assert.equal(seenSessions.size, 1);
  assert.equal(client._h2Pool.size, 1);
});

test('upstream client falls back transparently to HTTP/1.1 when h2 is not offered', async t => {
  const cert = makeTempCert();
  const server = https.createServer({ key: cert.key, cert: cert.cert }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const payload = JSON.stringify({
        method: req.method,
        url: req.url,
        body: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) });
      res.end(payload);
    });
  });
  const h1Sockets = new Set();
  server.on('connection', s => { h1Sockets.add(s); s.once('close', () => h1Sockets.delete(s)); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;

  const client = createUpstreamClient({
    connectEgress: directConnect,
    http1Agent: new https.Agent({ keepAlive: false, rejectUnauthorized: false }),
    rejectUnauthorized: false,
    timeout: 5000,
  });
  t.after(() => {
    client.destroy();
    for (const s of h1Sockets) s.destroy();
    server.close();
    cert.cleanup();
  });

  const res = await doRequest(client, {
    hostname: '127.0.0.1',
    port,
    method: 'POST',
    path: '/v1/h1',
    headers: { 'content-type': 'text/plain' },
  }, 'hello-h1');

  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(res.body.toString('utf8')), {
    method: 'POST',
    url: '/v1/h1',
    body: 'hello-h1',
  });
  assert.equal(client._h1Origins.has(`127.0.0.1:${port}`), true);
});
