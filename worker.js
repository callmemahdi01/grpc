import { connect } from 'cloudflare:sockets';

const UUID = '00000000-0000-4000-8000-000000000000';
const SERVICE_NAME = 'grpc';
const TARGET_HOST = 'proxyip.fxxk.dedyn.io';
const TARGET_PORT = 0;
const CONNECT_TIMEOUT_MS = 5000;
const MAX_REPLAY = 1 << 16;
const MAX_FRAME = 1 << 20;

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
    link.focus();
    link.select();
    link.setSelectionRange(0, link.value.length);
    status.textContent = document.execCommand('copy') ? 'کپی شد' : 'متن انتخاب شد؛ دستی کپی کنید';
  }
};
</script></body></html>`;
};

const USER_ID = Uint8Array.from(UUID.replace(/-/g, '').match(/../g), (h) => parseInt(h, 16));
const PATHS = new Set([`/${SERVICE_NAME}/Tun`, `/${SERVICE_NAME}/TunMulti`]);
const decoder = new TextDecoder();
const encoder = new TextEncoder();

const concat = (a, b) => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
};

const encodeFrame = (data) => {
  const length = [];
  let v = data.length;
  while (v >= 128) { length.push((v & 127) | 128); v >>>= 7; }
  length.push(v);
  const out = new Uint8Array(6 + length.length + data.length);
  new DataView(out.buffer).setUint32(1, 1 + length.length + data.length);
  out[5] = 10;
  out.set(length, 6);
  out.set(data, 6 + length.length);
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
  if (d.length < 22 || d[0] !== 0) return null;
  for (let i = 0; i < 16; i++) if (d[1 + i] !== USER_ID[i]) return null;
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
  return { version: d[0], cmd, port, host, offset: p };
};

const resolveIPv4 = async (host) => {
  if (/^\d+(\.\d+){3}$/.test(host) || host.includes(':')) return [host];
  try {
    const r = await fetch(`https://1.1.1.1/dns-query?name=${encodeURIComponent(host)}&type=A`, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(2000),
    });
    const ips = ((await r.json()).Answer || []).filter((a) => a.type === 1).map((a) => a.data);
    return [...new Set([...ips, host])];
  } catch {
    return [host];
  }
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

const dialFallback = async (port, fb) => {
  if (!fb.list) {
    const [, host = TARGET_HOST, customPort] = TARGET_HOST.match(/^(\[.+\]|[^:]+)(?::(\d+))?$/) || [];
    const targetPort = Number(customPort) || TARGET_PORT || port;
    fb.list = (await resolveIPv4(host.trim())).slice(0, 5).map((h) => ({ host: h, port: targetPort }));
  }
  while (fb.i < fb.list.length) {
    const { host, port: p } = fb.list[fb.i++];
    try { return await open(host, p); } catch {}
  }
  throw new Error('fallback failed');
};

const tunnel = async (request, writable, isWeb) => {
  const out = writable.getWriter();
  const reader = request.body.getReader();
  const fb = { list: null, i: 0 };
  let socket, writer, downlink, closed = false;
  let replay = [], replaySize = 0;
  let queue = Promise.resolve();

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

  const send = async (chunk) => {
    if (replay) {
      replay.push(chunk);
      replaySize += chunk.length;
      if (replaySize > MAX_REPLAY) replay = null;
    }
    await write(chunk);
  };

  const pipeDown = async (version, port) => {
    let head = Uint8Array.of(version, 0);
    for (;;) {
      let gotData = false;
      try {
        for await (const chunk of socket.readable) {
          gotData = true;
          replay = null;
          await out.write(encodeFrame(head ? concat(head, chunk) : chunk));
          head = null;
        }
      } catch {}
      if (gotData || closed || !replay || !TARGET_HOST) break;
      socket.close().catch(() => {});
      let retried = false;
      await enqueue(async () => {
        if (closed || !replay) return;
        socket = await dialFallback(port, fb);
        if (closed) return socket.close();
        writer = socket.writable.getWriter();
        for (const chunk of replay) await write(chunk);
        retried = true;
      });
      if (!retried) break;
    }
    await shutdown();
  };

  const start = async (data) => {
    const h = parseHeader(data);
    if (!h || h.cmd !== 1) throw new Error('bad request');
    try {
      socket = await open(h.host, h.port);
    } catch (err) {
      if (!TARGET_HOST) throw err;
      socket = await dialFallback(h.port, fb);
    }
    if (closed) return socket.close();
    writer = socket.writable.getWriter();
    if (h.offset < data.length) await send(data.subarray(h.offset));
    downlink = pipeDown(h.version, h.port).catch(fail);
  };

  try {
    let buf = new Uint8Array(0);
    while (!closed) {
      const { done, value } = await reader.read();
      if (done) break;
      buf = buf.length ? concat(buf, value) : value;
      let off = 0;
      while (buf.length - off >= 5) {
        if (buf[off] !== 0) throw new Error('compressed');
        const len = new DataView(buf.buffer, buf.byteOffset + off + 1, 4).getUint32(0);
        if (len > MAX_FRAME) throw new Error('frame too large');
        if (buf.length - off < 5 + len) break;
        for (const data of decodeMessage(buf.subarray(off + 5, off + 5 + len))) {
          await enqueue(() => {
            if (closed) return;
            return writer ? send(data) : start(data);
          });
        }
        off += 5 + len;
      }
      buf = buf.slice(off);
    }
    if (downlink) {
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
    if (request.method === 'GET' && pathname === '/') {
      return new Response(NGINX_HTML, { headers: { 'content-type': 'text/html; charset=utf-8' } });
    }
    if (request.method === 'GET' && pathname === '/conf') {
      return new Response(confPage(hostname), {
        headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
      });
    }
    const type = request.headers.get('content-type') || '';
    if (request.method !== 'POST' || !request.body || !type.startsWith('application/grpc') || !PATHS.has(pathname)) {
      return new Response(null, { status: 404 });
    }
    const { readable, writable } = new TransformStream();
    ctx.waitUntil(tunnel(request, writable, type.startsWith('application/grpc-web')));
    return new Response(readable, { headers: { 'content-type': type, 'cache-control': 'no-store' } });
  },
};
