import { connect } from 'cloudflare:sockets';

const UUID = '00000000-0000-4000-8000-000000000000';
const SERVICE_NAME = 'grpc';
const PROXY_IPS = [
  '103.83.86.112:8443',
  '107.189.2.206:8443',
  '159.60.146.81:443',
  '159.60.146.82:443',
  '185.65.151.81:443',
  '178.20.208.255:8443',
  '111.88.227.71:2053',
  'proxyip.fxxk.dedyn.io',
];
const NAT64_PREFIXES = ['2a00:1098:2b::', '2a01:4f8:c2c:123f:64::', '2a01:4f9:c010:3f02:64::'];
const CONNECT_TIMEOUT_MS = 3000;
const MAX_REPLAY = 1 << 16;
const MAX_FRAME = 1 << 20;
const READ_SIZE = 1 << 16;

const NGINX_HTML = `<!DOCTYPE html>
<html><head><title>Welcome to nginx!</title>
<style>html{color-scheme:light dark}body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif}</style>
</head><body><h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and working. Further configuration is required.</p>
<p>For online documentation and support please refer to <a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at <a href="http://nginx.com/">nginx.com</a>.</p>
<p><em>Thank you for using nginx.</em></p></body></html>`;

const confPage = (host) => {
  const query = new URLSearchParams({
    encryption: 'none', security: 'tls', sni: host, fp: 'chrome', alpn: 'h2',
    type: 'grpc', serviceName: SERVICE_NAME, mode: 'gun', authority: host,
  });
  const link = `vless://${UUID}@${host}:443?${query}#Worker-gRPC`.replace(/&/g, '&amp;');
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>کانفیگ</title>
<style>:root{color-scheme:light dark}body{max-width:35em;margin:2em auto;padding:0 1em;font-family:Tahoma,sans-serif}textarea{box-sizing:border-box;width:100%;direction:ltr}button{padding:.6em 1.5em;font:inherit}</style>
</head><body><h1>کانفیگ VLESS gRPC</h1>
<textarea id="link" rows="7" readonly aria-label="کانفیگ">${link}</textarea>
<button id="copy" type="button">کپی کانفیگ</button> <span id="status" role="status"></span>
<script>
document.getElementById('copy').onclick = async () => {
  const link = document.getElementById('link');
  const status = document.getElementById('status');
  try {
    await navigator.clipboard.writeText(link.value);
    status.textContent = 'کپی شد';
  } catch {
    link.select();
    status.textContent = 'متن را دستی کپی کنید';
  }
};
</script></body></html>`;
};

const USER_ID = Uint8Array.from(UUID.replace(/-/g, '').match(/../g), (h) => parseInt(h, 16));
const PATHS = new Set([`/${SERVICE_NAME}/Tun`, `/${SERVICE_NAME}/TunMulti`]);
const HTML_TYPE = 'text/html; charset=utf-8';
const decoder = new TextDecoder();
const encoder = new TextEncoder();

const concat = (parts, size) => {
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

const encodeFrame = (data, pad) => {
  const size = data.length + pad;
  let n = 1;
  for (let v = size; v >= 128; v >>>= 7) n++;
  const out = new Uint8Array(6 + n + size);
  new DataView(out.buffer).setUint32(1, 1 + n + size);
  out[5] = 10;
  let i = 6, v = size;
  for (; v >= 128; v >>>= 7) out[i++] = v | 128;
  out[i++] = v;
  out.set(data, i + pad);
  return out;
};

const encodeTrailer = (code) => {
  const text = encoder.encode(`grpc-status:${code}\r\n`);
  return Uint8Array.of(0x80, 0, 0, 0, text.length, ...text);
};

function* decodeMessage(msg) {
  for (let i = 0; i < msg.length; ) {
    if (msg[i++] !== 10) throw new Error('bad message');
    let n = 0, shift = 0, b;
    do { b = msg[i++]; n |= (b & 127) << shift; shift += 7; } while (b & 128 && shift < 28);
    if (b & 128 || i + n > msg.length) throw new Error('bad message');
    if (n) yield msg.subarray(i, i + n);
    i += n;
  }
}

const parseHeader = (d) => {
  if (d.length < 22 || d[0] !== 0 || !USER_ID.every((b, i) => d[i + 1] === b)) return null;
  let p = 18 + d[17];
  if (p + 4 > d.length) return null;
  const cmd = d[p], port = (d[p + 1] << 8) | d[p + 2], type = d[p + 3];
  p += 4;
  let host;
  if (type === 1) {
    if (p + 4 > d.length) return null;
    host = d.subarray(p, p + 4).join('.');
    p += 4;
  } else if (type === 2) {
    const len = d[p++];
    if (!len || p + len > d.length) return null;
    host = decoder.decode(d.subarray(p, p + len));
    p += len;
  } else if (type === 3) {
    if (p + 16 > d.length) return null;
    const g = [];
    for (let i = 0; i < 16; i += 2) g.push(((d[p + i] << 8) | d[p + i + 1]).toString(16));
    host = `[${g.join(':')}]`;
    p += 16;
  } else return null;
  return { cmd, port, host, offset: p };
};

const open = async (hostname, port) => {
  const socket = connect({ hostname, port });
  socket.closed.catch(() => {});
  let timer;
  try {
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => { timer = setTimeout(reject, CONNECT_TIMEOUT_MS, new Error('timeout')); }),
    ]);
    return socket;
  } catch (err) {
    socket.close().catch(() => {});
    throw err;
  } finally {
    clearTimeout(timer);
  }
};

const resolveIPv4 = async (host) => {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return host;
  if (host.startsWith('[')) throw new Error('ipv6 target');
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: 'application/dns-json' },
    signal: AbortSignal.timeout(CONNECT_TIMEOUT_MS),
    cf: { cacheEverything: true, cacheTtl: 300 },
  });
  if (!res.ok) throw new Error('dns failed');
  const ip = (await res.json()).Answer?.find((a) => a.type === 1)?.data;
  if (!ip) throw new Error('no A record');
  return ip;
};

const toNat64 = (prefix, ip) => {
  const hex = ip.split('.').map((n) => Number(n).toString(16).padStart(2, '0')).join('');
  return `[${prefix}${hex.slice(0, 4)}:${hex.slice(4)}]`;
};

const ROUTES = [
  open,
  ...PROXY_IPS.map((address) => {
    const [ip, port] = address.split(':');
    return () => open(ip, Number(port));
  }),
  ...NAT64_PREFIXES.map((prefix) => async (host, port) => open(toNat64(prefix, await resolveIPv4(host)), port)),
];

const goodRoutes = new Map();

const tunnel = async (request, writable, isWeb) => {
  const out = writable.getWriter();
  const reader = request.body.getReader();
  let socket, writer, downlink, closed = false, ended = false, first = 0, route = 0, tries = 0;
  let replay = [], replaySize = 0;
  let queue = Promise.resolve();

  const dial = async (host, port) => {
    while (!closed && tries < ROUTES.length) {
      route = (first + tries++) % ROUTES.length;
      try {
        return await ROUTES[route](host, port);
      } catch {}
    }
    throw new Error('no route');
  };

  const shutdown = async (code = 0) => {
    if (closed) return;
    closed = true;
    socket?.close().catch(() => {});
    try {
      if (isWeb) await out.write(encodeTrailer(code));
      await out.close();
    } catch {}
    reader.cancel().catch(() => {});
  };
  const fail = () => shutdown(13);
  const enqueue = (task) => (queue = queue.then(task).catch(fail));

  const write = (chunk) => writer.write(chunk).catch(() => {});

  const send = (chunk) => {
    if (replay) {
      replay.push(chunk);
      replaySize += chunk.length;
      if (replaySize > MAX_REPLAY) replay = null;
    }
    return write(chunk);
  };

  const pipeDown = async (host, port) => {
    let pad = 2;
    for (;;) {
      let view = new Uint8Array(READ_SIZE);
      let gotData = false;
      try {
        const source = socket.readable.getReader({ mode: 'byob' });
        for (;;) {
          const { done, value } = await source.read(view);
          if (done) break;
          if (!gotData) {
            if (goodRoutes.size >= 1000) goodRoutes.clear();
            goodRoutes.set(`${host}:${port}`, route);
          }
          gotData = true;
          replay = null;
          await out.write(encodeFrame(value, pad));
          pad = 0;
          view = new Uint8Array(value.buffer);
        }
      } catch {}
      if (gotData || closed || !replay || tries >= ROUTES.length) break;
      socket.close().catch(() => {});
      let retried = false;
      await enqueue(async () => {
        if (closed || !replay) return;
        socket = await dial(host, port);
        if (closed) return socket.close();
        writer = socket.writable.getWriter();
        for (const chunk of replay) await write(chunk);
        if (ended) await writer.close().catch(() => {});
        retried = true;
      });
      if (!retried) break;
    }
    await shutdown();
  };

  const start = async (data) => {
    const h = parseHeader(data);
    if (!h || h.cmd !== 1) throw new Error('bad request');
    first = goodRoutes.get(`${h.host}:${h.port}`) ?? 0;
    socket = await dial(h.host, h.port);
    if (closed) return socket.close();
    writer = socket.writable.getWriter();
    if (h.offset < data.length) await send(data.subarray(h.offset));
    downlink = pipeDown(h.host, h.port).catch(fail);
  };

  const forward = (data) => {
    if (!replay) return write(data);
    return enqueue(() => {
      if (closed) return;
      return writer ? send(data) : start(data);
    });
  };

  try {
    const parts = [];
    let size = 0, need = 5;
    while (!closed) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      size += value.length;
      if (size < need) continue;
      const buf = parts.length === 1 ? value : concat(parts, size);
      const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      let off = 0;
      need = 5;
      while (size - off >= 5) {
        if (buf[off] !== 0) throw new Error('compressed');
        const len = view.getUint32(off + 1);
        if (len > MAX_FRAME) throw new Error('frame too large');
        if (size - off < 5 + len) {
          need = 5 + len;
          break;
        }
        for (const data of decodeMessage(buf.subarray(off + 5, off + 5 + len))) await forward(data);
        off += 5 + len;
      }
      parts.length = 0;
      size -= off;
      if (size) parts.push(buf.subarray(off));
    }
    if (downlink) {
      ended = true;
      await writer.close().catch(() => {});
      await downlink;
    } else {
      await shutdown();
    }
  } catch {
    await fail();
  }
};

export default {
  fetch(request, env, ctx) {
    const { pathname, hostname } = new URL(request.url);
    if (request.method === 'GET') {
      if (pathname === '/') {
        return new Response(NGINX_HTML, { headers: { 'content-type': HTML_TYPE, 'cache-control': 'public, max-age=86400' } });
      }
      if (pathname === `/${UUID}`) {
        return new Response(confPage(hostname), { headers: { 'content-type': HTML_TYPE, 'cache-control': 'no-store' } });
      }
    }
    const type = request.headers.get('content-type') || '';
    if (request.method !== 'POST' || !request.body || !type.startsWith('application/grpc') || !PATHS.has(pathname)) {
      return new Response(null, { status: 404 });
    }
    const { readable, writable } = new IdentityTransformStream();
    ctx.waitUntil(tunnel(request, writable, type.startsWith('application/grpc-web')));
    return new Response(readable, { headers: { 'content-type': type, 'cache-control': 'no-store' } });
  },
};
