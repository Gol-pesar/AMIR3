import { connect } from 'cloudflare:sockets';

const DEFAULT_KEY = '1234';
const PROXY_DIAL_WIDTH = 2;
const DIRECT_DIAL_WIDTH = 2;
const DIAL_TIMEOUT_MS = 3500;
const DNS_CACHE_LIMIT = 256;
const IDLE_TIMEOUT_MS = 60000;

const enc = new TextEncoder();
const dec = new TextDecoder();
const ACK_PLAIN = enc.encode('OK');

const activeSessions = new Map();
const dnsCache = new Map();

function applyXor(buf, key) {
  const src = asBytes(buf);
  const n = src.length;
  const out = new Uint8Array(n);
  if (!n) return out;
  const m = key.length;
  for (let i = 0; i < n; i++) {
    out[i] = src[i] ^ key[i % m];
  }
  return out;
}

async function signHmac(key, msg) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, msg));
}

function asBytes(val) {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  if (ArrayBuffer.isView(val)) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
  return new Uint8Array(val || 0);
}

function joinBytes(chunks) {
  const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

function sweepSessions() {
  const now = Date.now();
  for (const [sid, ctx] of activeSessions.entries()) {
    if (ctx.closed || now - ctx.touched > IDLE_TIMEOUT_MS) {
      teardownSession(sid, ctx);
    }
  }
}

function teardownSession(sid, ctx) {
  ctx.closed = true;
  try { ctx.writer?.releaseLock(); } catch {}
  try { ctx.reader?.releaseLock(); } catch {}
  try { ctx.socket?.close(); } catch {}
  activeSessions.delete(sid);
}

export default {
  async fetch(request, env) {
    sweepSessions();
    const parsedUrl = new URL(request.url);
    const secret =
      env && env.SECRET !== undefined && env.SECRET !== ''
        ? String(env.SECRET)
        : DEFAULT_KEY;

    if (request.method === 'POST' && parsedUrl.pathname === '/tunnel') {
      return await handleTunnelRequest(request, secret);
    }

    return new Response(
      '<!doctype html><html><head><title>nginx</title></head><body><h1>Welcome to nginx!</h1></body></html>',
      { status: 200, headers: { 'content-type': 'text/html;charset=utf-8' } }
    );
  },
};

async function handleTunnelRequest(request, secret) {
  try {
    const sid = request.headers.get('X-Session-ID') || '';
    const mode = request.headers.get('X-Action') || 'push';
    if (!sid) return new Response('Missing session id', { status: 400 });

    const bodyBytes = new Uint8Array(await request.arrayBuffer());

    if (mode === 'init') {
      const hs = decodeInit(bodyBytes, secret);
      if (!hs.valid) return new Response('Unauthorized', { status: 403 });

      const socket = await dialDestination(hs, secret);
      const writer = socket.writable.getWriter();
      const reader = socket.readable.getReader();

      const ctx = {
        key: hs.key,
        socket,
        writer,
        reader,
        incoming: [],
        closed: false,
        touched: Date.now(),
      };
      activeSessions.set(sid, ctx);

      (async () => {
        try {
          while (!ctx.closed) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value?.byteLength) {
              ctx.incoming.push(value);
              ctx.touched = Date.now();
            }
          }
        } catch {} finally {
          ctx.closed = true;
        }
      })();

      if (hs.initialData && hs.initialData.byteLength > 0) {
        await writer.write(hs.initialData);
      }

      const mac = await signHmac(ctx.key, ACK_PLAIN);
      const ackBlock = applyXor(mac.subarray(0, 16), ctx.key);

      await sleep(90);
      const downPayload = drainIncoming(ctx);
      const responseBody = joinBytes([ackBlock, downPayload]);

      return new Response(responseBody, {
        status: 200,
        headers: {
          'content-type': 'application/octet-stream',
          'X-Session-Alive': ctx.closed ? '0' : '1',
        },
      });
    }

    const ctx = activeSessions.get(sid);
    if (!ctx) {
      return new Response('Unknown session', { status: 410 });
    }
    ctx.touched = Date.now();

    if (mode === 'close') {
      teardownSession(sid, ctx);
      return new Response('OK', { status: 200 });
    }

    if (bodyBytes.byteLength > 0 && !ctx.closed) {
      const plainChunk = applyXor(bodyBytes, ctx.key);
      await ctx.writer.write(plainChunk);
    }

    await sleep(45);
    const downPayload = drainIncoming(ctx);
    const stillAlive = !ctx.closed || downPayload.byteLength > 0;

    if (ctx.closed && downPayload.byteLength === 0) {
      teardownSession(sid, ctx);
    }

    return new Response(downPayload, {
      status: 200,
      headers: {
        'content-type': 'application/octet-stream',
        'X-Session-Alive': stillAlive ? '1' : '0',
      },
    });
  } catch (err) {
    return new Response('Error: ' + (err?.message || err), { status: 500 });
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function drainIncoming(ctx) {
  if (ctx.incoming.length === 0) return new Uint8Array(0);
  const merged = joinBytes(ctx.incoming);
  ctx.incoming.length = 0;
  return applyXor(merged, ctx.key);
}

function decodeInit(raw, secret) {
  if (!raw || raw.byteLength < 22) return { valid: false };
  const iv = raw.subarray(0, 16);
  const secBytes = enc.encode(secret);
  if (secBytes.length < 1) return { valid: false };

  const key = new Uint8Array(16);
  for (let i = 0; i < 16; i++) key[i] = secBytes[i % secBytes.length] ^ iv[i];

  const clear = applyXor(raw.subarray(16), key);
  if (clear.byteLength < 6) return { valid: false };

  let idx = 0;
  const op = clear[idx++];
  if (op !== 1 && op !== 2) return { valid: false };

  const port = (clear[idx] << 8) | clear[idx + 1];
  idx += 2;
  if (port <= 0 || port > 65535) return { valid: false };

  const addrType = clear[idx++];
  let host = '';
  if (addrType === 1) {
    if (idx + 4 > clear.byteLength) return { valid: false };
    host = `${clear[idx]}.${clear[idx + 1]}.${clear[idx + 2]}.${clear[idx + 3]}`;
    idx += 4;
  } else if (addrType === 2) {
    if (idx + 1 > clear.byteLength) return { valid: false };
    const hLen = clear[idx++];
    if (hLen === 0 || idx + hLen > clear.byteLength) return { valid: false };
    host = dec.decode(clear.subarray(idx, idx + hLen));
    idx += hLen;
  } else if (addrType === 3) {
    if (idx + 16 > clear.byteLength) return { valid: false };
    const groups = [];
    for (let i = 0; i < 8; i++) {
      groups.push(((clear[idx + i * 2] << 8) | clear[idx + i * 2 + 1]).toString(16));
    }
    host = groups.join(':');
    idx += 16;
  } else {
    return { valid: false };
  }
  if (!host) return { valid: false };

  if (idx + 2 > clear.byteLength) return { valid: false };
  const proxyLen = (clear[idx] << 8) | clear[idx + 1];
  idx += 2;
  if (idx + proxyLen > clear.byteLength) return { valid: false };

  const proxyTarget =
    proxyLen > 0 ? dec.decode(clear.subarray(idx, idx + proxyLen)).trim() : '';
  idx += proxyLen;

  return {
    valid: true,
    host,
    port,
    proxyTarget,
    key,
    initialData: clear.subarray(idx),
  };
}

async function dialDestination(hs, secret) {
  const { host, port, proxyTarget } = hs;
  const reasons = [];

  try {
    const winner = await raceTcp(
      Array.from({ length: DIRECT_DIAL_WIDTH }, () => ({ hostname: host, port }))
    );
    return winner.socket;
  } catch (err) {
    reasons.push('direct: ' + (err?.message || err));
  }

  if (proxyTarget) {
    try {
      const pool = await resolveProxyPool(proxyTarget, host, secret);
      return await connectProxyPool(pool, host, port, true);
    } catch (err) {
      reasons.push('proxy: ' + (err?.message || err));
    }
  }

  throw new Error('dial failed: ' + reasons.join(' | '));
}

async function openTcp(hostname, port) {
  const sock = connect({ hostname, port });
  await Promise.race([
    sock.opened,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error(`timeout ${hostname}:${port}`)), DIAL_TIMEOUT_MS)
    ),
  ]);
  return sock;
}

async function raceTcp(targets) {
  if (targets.length === 1) {
    return {
      socket: await openTcp(targets[0].hostname, targets[0].port),
      target: targets[0],
    };
  }
  const pending = targets.map((t) =>
    openTcp(t.hostname, t.port).then((socket) => ({ socket, target: t }))
  );
  const first = await Promise.any(pending);
  for (const item of pending) {
    item.then((entry) => {
      if (entry.socket !== first.socket) {
        try { entry.socket.close(); } catch {}
      }
    }).catch(() => {});
  }
  return first;
}

async function connectProxyPool(pool, fallbackHost, fallbackPort, allowFallback = true) {
  if (pool && pool.length > 0) {
    const step = Math.max(1, PROXY_DIAL_WIDTH);
    for (let i = 0; i < pool.length; i += step) {
      const batch = [];
      for (let j = 0; j < step && i + j < pool.length; j++) {
        const [hostname, port] = pool[i + j];
        batch.push({ hostname, port });
      }
      try {
        const win = await raceTcp(batch);
        return win.socket;
      } catch {}
    }
  }
  if (allowFallback) {
    return await openTcp(fallbackHost, fallbackPort);
  }
  throw new Error('proxy pool exhausted');
}

function cacheDns(k, entry) {
  if (dnsCache.size >= DNS_CACHE_LIMIT) {
    const oldest = dnsCache.keys().next().value;
    if (oldest !== undefined) dnsCache.delete(oldest);
  }
  dnsCache.set(k, entry);
}

async function queryDoh(name, rrtype, endpoint = 'https://cloudflare-dns.com/dns-query') {
  const cacheKey = `${name}:${rrtype}`;
  const now = Date.now();
  const hit = dnsCache.get(cacheKey);
  if (hit && now < hit.expires) return hit.records;

  const qtype = { A: 1, TXT: 16, AAAA: 28 }[rrtype] || 1;
  const labels = name.replace(/\.$/, '').split('.').filter(Boolean);
  if (!labels.length) return [];

  const wireParts = [];
  for (const lbl of labels) {
    const b = enc.encode(lbl);
    if (b.length === 0 || b.length > 63) return [];
    wireParts.push(new Uint8Array([b.length]), b);
  }
  wireParts.push(new Uint8Array([0]));
  const qname = joinBytes(wireParts);

  const pkt = new Uint8Array(12 + qname.length + 4);
  const dv = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
  dv.setUint16(0, Math.floor(Math.random() * 65535), false);
  dv.setUint16(2, 0x0100, false);
  dv.setUint16(4, 1, false);
  pkt.set(qname, 12);
  dv.setUint16(12 + qname.length, qtype, false);
  dv.setUint16(12 + qname.length + 2, 1, false);

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/dns-message',
        accept: 'application/dns-message',
      },
      body: pkt,
    });
    if (!res.ok) return [];
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength < 12) return [];

    const rdv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const qcount = rdv.getUint16(4, false);
    const acount = rdv.getUint16(6, false);
    let off = 12;

    for (let i = 0; i < qcount; i++) {
      while (off < buf.length && buf[off] !== 0) {
        if ((buf[off] & 0xc0) === 0xc0) { off += 2; break; }
        off += buf[off] + 1;
      }
      if (off < buf.length && buf[off] === 0) off += 1;
      off += 4;
    }

    const records = [];
    for (let i = 0; i < acount && off + 10 <= buf.length; i++) {
      while (off < buf.length && buf[off] !== 0) {
        if ((buf[off] & 0xc0) === 0xc0) { off += 2; break; }
        off += buf[off] + 1;
      }
      if (off < buf.length && buf[off] === 0) off += 1;
      if (off + 10 > buf.length) break;

      const rtype = rdv.getUint16(off, false);
      off += 4;
      const ttl = rdv.getUint32(off, false);
      off += 4;
      const rdlen = rdv.getUint16(off, false);
      off += 2;
      if (off + rdlen > buf.length) break;

      const rdata = buf.subarray(off, off + rdlen);
      off += rdlen;

      let value = '';
      if (rtype === 1 && rdlen === 4) {
        value = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
      } else if (rtype === 28 && rdlen === 16) {
        const segs = [];
        for (let j = 0; j < 16; j += 2) {
          segs.push(((rdata[j] << 8) | rdata[j + 1]).toString(16));
        }
        value = segs.join(':');
      } else if (rtype === 16) {
        let p = 0;
        const pieces = [];
        while (p < rdlen) {
          const slen = rdata[p++];
          if (p + slen > rdlen) break;
          pieces.push(dec.decode(rdata.subarray(p, p + slen)));
          p += slen;
        }
        value = pieces.join('');
      }
      records.push({ type: rtype, data: value, ttl });
    }

    const matching = records.filter((r) => r.type === qtype);
    const minTtl = matching.length ? Math.min(...matching.map((r) => r.ttl)) : 300;
    cacheDns(cacheKey, { records, expires: now + Math.max(minTtl || 300, 300) * 1000 });
    return records;
  } catch {
    return [];
  }
}

function isLiteralIp(str) {
  return (
    /^\d{1,3}(\.\d{1,3}){3}$/.test(str) ||
    (str.includes(':') && /^[0-9a-fA-F:]+$/.test(str))
  );
}

async function resolveProxyPool(proxySpec, destDomain, seedSalt) {
  const entries = proxySpec.split(',').map((s) => s.trim()).filter(Boolean);
  const candidates = [];

  function splitHostPort(item) {
    if (item.startsWith('[')) {
      const match = item.match(/^\[([^\]]+)\]:(\d+)$/);
      if (match) return [match[1], parseInt(match[2], 10)];
    }
    const colon = item.lastIndexOf(':');
    if (colon > 0 && /^\d+$/.test(item.slice(colon + 1))) {
      return [item.slice(0, colon), parseInt(item.slice(colon + 1), 10)];
    }
    return [item, 443];
  }

  function extractTxtTargets(txtList) {
    return txtList
      .flatMap((line) => {
        if (line.startsWith('"') && line.endsWith('"')) line = line.slice(1, -1);
        return line.replace(/\\010/g, ',').replace(/\n/g, ',').split(',').map((s) => s.trim()).filter(Boolean);
      })
      .map((entry) => splitHostPort(entry));
  }

  for (const rawEntry of entries) {
    let [h, p] = splitHostPort(rawEntry);
    const tpMatch = rawEntry.match(/\.tp(\d+)/);
    if (tpMatch) p = parseInt(tpMatch[1], 10);
    if (isLiteralIp(h)) {
      candidates.push([h, p]);
      continue;
    }
    const [txtRes, aRes] = await Promise.all([queryDoh(h, 'TXT'), queryDoh(h, 'A')]);
    const txtVals = txtRes.filter((r) => r.type === 16).map((r) => r.data);
    const txtParsed = extractTxtTargets(txtVals);
    if (txtParsed.length) {
      candidates.push(...txtParsed);
      continue;
    }
    const aVals = aRes.filter((r) => r.type === 1).map((r) => r.data);
    if (aVals.length) {
      candidates.push(...aVals.map((ip) => [ip, p]));
      continue;
    }
    const aaaaRes = await queryDoh(h, 'AAAA');
    const aaaaVals = aaaaRes.filter((r) => r.type === 28).map((r) => `[${r.data}]`);
    if (aaaaVals.length) {
      candidates.push(...aaaaVals.map((ip) => [ip, p]));
    } else {
      candidates.push([h, p]);
    }
  }

  const rootDomain = destDomain.includes('.')
    ? destDomain.split('.').slice(-2).join('.')
    : destDomain;
  let state = [...(rootDomain + seedSalt)].reduce((acc, ch) => acc + ch.charCodeAt(0), 0);
  candidates.sort((a, b) => a[0].localeCompare(b[0]));
  const ordered = [...candidates].sort(
    () => ((state = (state * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff) - 0.5
  );
  return ordered.slice(0, 8);
}
