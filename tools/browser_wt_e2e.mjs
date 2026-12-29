#!/usr/bin/env node
// Worker protocol-level E2E across WebTransport and WebSocket in real Headless Chromium.
// The page drives the Worker directly and selects fallback candidates in JavaScript.
// The Wasm drivers and Rust fallback policy are outside the scope of this test.
//
// Uses zero external npm dependencies (Node.js 22+ built-in WebSocket + fetch + Chrome DevTools Protocol).
// Verifies:
// 1. `CertBootstrapServer` HTTP `/cert-hash` CORS discovery + 14-day self-signed SHA-256 pinning.
// 2. Zero-COOP/COEP Dedicated Web Worker (`reelback_wt_worker.js`) launching `new WebTransport`
//    with `{ allowPooling: false, serverCertificateHashes: [...] }`.
// 3. Real QUIC bidirectional handshake + echoes across all 6 semantic lanes:
//    - Lane 0 (`UnreliableFast`): QUIC datagrams
//    - Lane 3 (`ReliableBulk`): 32 KiB payload over fixed long-lived bulk stream pool
//    - Lane 4 (`ReliableOrdered`): ordered control messages
// 4. Dead QUIC endpoint -> WS fallback, post-connect auth rejection and normal close on both transports.

import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function findChromiumBinary() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates = [];
  if (process.platform === "win32") {
    const localApp = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    const pwDir = path.join(localApp, "ms-playwright");
    if (fs.existsSync(pwDir)) {
      for (const entry of fs.readdirSync(pwDir)) {
        if (entry.startsWith("chromium-")) {
          candidates.push(path.join(pwDir, entry, "chrome-win64", "chrome.exe"));
          candidates.push(path.join(pwDir, entry, "chrome-win", "chrome.exe"));
        }
      }
    }
    candidates.push(
      path.join(process.env.PROGRAMFILES || "", "Google", "Chrome", "Application", "chrome.exe"),
      path.join(process.env["PROGRAMFILES(X86)"] || "", "Microsoft", "Edge", "Application", "msedge.exe")
    );
  } else if (process.platform === "darwin") {
    candidates.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
  } else {
    candidates.push("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome");
  }
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return null;
}

// Serialized into the test page. Each attempt owns a fresh, single-session Worker.
async function runBrowserTest({ wt_url, cert_url, dead_wt_url, ws_url }) {
  const certResp = await fetch(cert_url);
  if (!certResp.ok) throw new Error("cert-hash HTTP " + certResp.status);
  const cert = await certResp.json();
  if (cert.sha256_bytes.length !== 32) throw new Error("invalid certificate digest");
  const result = { crossOriginIsolated: self.crossOriginIsolated, certValidDays: cert.valid_days };
  const encode = text => new TextEncoder().encode(text);
  let worker;
  function waitFor(type, lane) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("timeout waiting for " + type)), 10000);
      function onMessage({ data }) {
        const interrupted = data.type === "disconnected" && (type === "connected" || type === "message");
        if (!interrupted && (data.type !== type || (lane != null && data.lane !== lane))) return;
        clearTimeout(timer);
        worker.removeEventListener("message", onMessage);
        if (data.type === "disconnected" && type === "message") reject(new Error(JSON.stringify(data)));
        else resolve(data);
      }
      worker.addEventListener("message", onMessage);
    });
  }
  async function dial(urls) {
    for (const url of urls) {
      worker?.terminate();
      worker = new Worker("/worker.js");
      const wt = url.startsWith("https://");
      let options;
      worker.onmessage = ({ data }) => {
        if (data.type === "__wt_opts") options = data;
      };
      const handshake = waitFor("connected");
      const authPayload = encode("chromium-e2e-token").buffer;
      const hashes = wt ? [new Uint8Array(cert.sha256_bytes).buffer] : [];
      worker.postMessage({
        type: "connect", url, authPayload, bulkStreams: 2, maxReliable: 256 * 1024,
        maxUnreliable: 1200, preferredBulkChunk: 16 * 1024, wsBackpressureBytes: 16 * 1024,
        keepaliveIntervalMs: 1000, handshakeTimeoutMs: url === dead_wt_url ? 1800 : 8000,
        initialRxCredits: 64, serverCertificateHashes: hashes,
      }, [authPayload, ...hashes]);
      const event = await handshake;
      const pinned = options?.url === url && options.allowPooling === false && options.hasHashes;
      if (event.type === "connected") {
        if (wt) result.allowPoolingForcedFalse = (result.allowPoolingForcedFalse ?? true) && pinned;
        return { ...event, url };
      }
      if (!pinned || !["transport_fault", "timed_out"].includes(event.kind)) {
        throw new Error("unexpected handshake failure " + JSON.stringify(event));
      }
      if (url === dead_wt_url) result.deadWtFailure = event.kind;
    }
    throw new Error("no transport connected");
  }
  function send(lane, bytes) {
    const payload = bytes.slice().buffer;
    worker.postMessage({ type: "send", lane, payload }, [payload]);
  }
  async function echoes(ws = false) {
    const payloads = [encode("lane0-fast-ping"), encode("latest"), encode("unordered"), Uint8Array.from({ length: 32 * 1024 }, (_, i) => i * 37),
      encode("lane4-ordered-control-rpc"), encode("gameplay")];
    const [fastEchoOk, latestEchoOk, unorderedEchoOk, bulkEchoOk, orderedEchoOk, gameplayEchoOk] = await Promise.all(payloads.map(async (bytes, lane) => {
      const echo = waitFor("message", lane);
      send(lane, bytes);
      const received = new Uint8Array((await echo).payload);
      worker.postMessage(!ws && lane < 2 ? "fast_ack" : { type: "rx_credit", count: 1 });
      return received.length === bytes.length && received.every((v, i) => v === bytes[i]);
    }));
    return { fastEchoOk, latestEchoOk, unorderedEchoOk, bulkEchoOk, orderedEchoOk, gameplayEchoOk };
  }
  function triggerAuthReject() {
    const rejected = waitFor("disconnected");
    send(4, encode("trigger-auth-reject"));
    return rejected;
  }
  async function close(code) {
    const closing = waitFor("disconnected");
    worker.postMessage({ type: "disconnect", code });
    const event = await closing;
    return event.kind === "local_close" && event.code === code;
  }
  try {
    const wt = await dial([wt_url]);
    result.connectedBulkStreams = wt.bulkStreams;
    result.maxUnreliable = wt.maxUnreliable;
    Object.assign(result, await echoes());
    result.cleanCloseOk = await close(0);

    await dial([wt_url]);
    result.wtAuthClose = await triggerAuthReject();

    const ws = await dial([dead_wt_url, ws_url]);
    result.fallbackOk = ws.url === ws_url && ws.bulkStreams === 1 && ws.maxUnreliable === 1200;
    result.ws = await echoes(true);
    result.wsAuthClose = await triggerAuthReject();

    await dial([ws_url]);
    // Keep the Worker alive until the socket has finished closing on the wire.
    const wireClose = waitFor("__ws_closed");
    const [localClose] = await Promise.all([close(7), wireClose]);
    result.ws.cleanCloseOk = localClose;
    return result;
  } finally {
    worker?.terminate();
  }
}

async function startStaticPageServer(workerJsPath, info) {
  const workerJs = fs.readFileSync(workerJsPath, "utf8");
  const spyPrefix = `
const __OrigWT = self.WebTransport;
self.WebTransport = function(url, opts) {
  const transport = new __OrigWT(url, opts);
  self.postMessage({
    type: "__wt_opts",
    url,
    allowPooling: opts && opts.allowPooling,
    hasHashes: Boolean(opts && opts.serverCertificateHashes && opts.serverCertificateHashes.length === 1),
  });
  return transport;
};
const __OrigWS = self.WebSocket;
self.WebSocket = function(url) {
  const ws = new __OrigWS(url);
  ws.addEventListener("close", () => self.postMessage({ type: "__ws_closed" }));
  return ws;
};
`;
  const servedWorkerJs = spyPrefix + "\n" + workerJs;

  const html = `<!doctype html>
<html><head><meta charset="utf-8"><title>Reelback WebTransport E2E</title></head>
<body>
<script>
window.__runE2E = () => (${runBrowserTest})(${JSON.stringify(info)});
</script>
</body></html>`;

  const server = http.createServer((req, res) => {
    // Intentionally omit COOP/COEP headers to prove zero-COOP/COEP Dedicated Worker contract!
    if (req.url === "/worker.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(servedWorkerJs);
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return { server, url: `http://127.0.0.1:${port}/` };
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve);
      this.ws.addEventListener("error", event => reject(new Error("CDP connection failed: " + event.message, { cause: event.error })));
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    const p = new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
    this.ws.send(JSON.stringify({ id, method, params }));
    return p;
  }
  close() {
    try { this.ws.close(); } catch (_) {}
  }
}

async function main() {
  const chromeBin = findChromiumBinary();
  if (!chromeBin) {
    console.error("ERROR: Chromium binary not found (set CHROME_PATH or install Playwright Chromium).");
    process.exit(1);
  }
  console.log("[1/4] Building and starting native browser_e2e_harness...");
  const cargoArgs = ["run", "-p", "reelback-stress", "--bin", "browser_e2e_harness"];
  const harness = spawn("cargo", cargoArgs, {
    cwd: ROOT,
    env: process.env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const harnessExit = new Promise(resolve => harness.once("exit", resolve));
  let harnessStderr = "";
  harness.stderr.on("data", (chunk) => { harnessStderr += chunk.toString("utf8"); });

  try {
    const info = await new Promise((resolve, reject) => {
      let buf = "";
      const timer = setTimeout(() => reject(new Error("browser_e2e_harness startup timeout\n" + harnessStderr)), 600000);
      harness.stdout.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        const nl = buf.indexOf("\n");
        if (nl !== -1) {
          clearTimeout(timer);
          try { resolve(JSON.parse(buf.slice(0, nl).trim())); }
          catch (e) { reject(e); }
        }
      });
      harness.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`browser_e2e_harness exited early (${code}): ${harnessStderr}`));
      });
    });
    console.log("  Native harness ready:", info);

    const workerJsPath = path.join(ROOT, "crates", "reelback-webtransport-web", "js", "reelback_wt_worker.js");
    const { server: pageServer, url: pageUrl } = await startStaticPageServer(workerJsPath, info);

    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "reelback-wt-chrome-"));
    console.log("[2/4] Launching Headless Chromium via CDP...");
    const chrome = spawn(chromeBin, [
      "--headless=new",
      "--remote-debugging-port=0",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-gpu",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ], { stdio: ["ignore", "ignore", "pipe"] });

    let cdpBrowser = null;
    let cdpPage = null;
    try {
      const cdpWsUrl = await new Promise((resolve, reject) => {
        let errBuf = "";
        const timer = setTimeout(() => reject(new Error("Chromium CDP timeout:\n" + errBuf)), 20000);
        chrome.stderr.on("data", (chunk) => {
          errBuf += chunk.toString("utf8");
          const m = errBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
          if (m) {
            clearTimeout(timer);
            resolve(m[1]);
          }
        });
        chrome.on("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`Chromium exited early (${code}):\n${errBuf}`));
        });
      });

      cdpBrowser = new CdpClient(cdpWsUrl);
      const { targetId } = await cdpBrowser.send("Target.createTarget", { url: pageUrl });
      const port = new URL(cdpWsUrl).port;
      const listResp = await fetch(`http://127.0.0.1:${port}/json/list`);
      const targets = await listResp.json();
      const pageTarget = targets.find((t) => t.id === targetId);
      if (!pageTarget || !pageTarget.webSocketDebuggerUrl) {
        throw new Error("Could not find page CDP WebSocket URL");
      }
      cdpPage = new CdpClient(pageTarget.webSocketDebuggerUrl);
      await cdpPage.send("Page.enable");
      await cdpPage.send("Runtime.enable");

      // Wait until the page script defines window.__runE2E() instead of a fixed sleep.
      const readyDeadline = Date.now() + 10000;
      while (Date.now() < readyDeadline) {
        const probe = await cdpPage.send("Runtime.evaluate", {
          expression: "typeof window.__runE2E === 'function'",
          returnByValue: true,
        });
        if (probe.result && probe.result.value === true) break;
        await new Promise((r) => setTimeout(r, 50));
      }
      console.log("[3/4] Running Chromium Worker protocol-level E2E across WT and WS...");
      const evalRes = await cdpPage.send("Runtime.evaluate", {
        expression: "window.__runE2E()",
        awaitPromise: true,
        returnByValue: true,
      });
      if (evalRes.exceptionDetails) {
        throw new Error("Browser E2E exception: " + JSON.stringify(evalRes.exceptionDetails, null, 2));
      }
      const res = evalRes.result.value;
      console.log("[4/4] Browser E2E result:", JSON.stringify(res));

      const exit = await Promise.race([harnessExit, new Promise(resolve => setTimeout(resolve, 5000, "timeout").unref())]);
      const checks = [
        ["crossOriginIsolated === false (zero COOP/COEP)", res.crossOriginIsolated === false],
        ["certValidDays === 14", res.certValidDays === 14],
        ["allowPooling === false + serverCertificateHashes", res.allowPoolingForcedFalse === true],
        ["connectedBulkStreams === 2", res.connectedBulkStreams === 2],
        ["maxUnreliable > 0", res.maxUnreliable > 0],
        ...["latestEchoOk", "unorderedEchoOk", "gameplayEchoOk"].map(key => [key, res[key] && res.ws[key]]),
        ["Lane 0 UnreliableFast datagram echo", res.fastEchoOk === true],
        ["Lane 3 ReliableBulk 32 KiB stream echo", res.bulkEchoOk === true],
        ["Lane 4 ReliableOrdered stream echo", res.orderedEchoOk === true],
        ["WT clean close", res.cleanCloseOk === true],
        ["WT post-connect AuthRejected(0x5343)", res.wtAuthClose.kind === "auth_rejected" && res.wtAuthClose.code === 21315],
        ["Dead WT -> WS fallback driven by the page", Boolean(res.deadWtFailure) && res.fallbackOk],
        ["WS Lane 0 fast echo", res.ws.fastEchoOk],
        ["WS Lane 3 bulk 32 KiB echo", res.ws.bulkEchoOk],
        ["WS Lane 4 ordered echo", res.ws.orderedEchoOk],
        ["WS post-connect AuthRejected(0x5343)", res.wsAuthClose.kind === "auth_rejected" && res.wsAuthClose.code === 21315],
        ["WS clean close confirmed by native peer", res.ws.cleanCloseOk && exit === 0],
      ];
      let passed = 0;
      for (const [label, ok] of checks) {
        console.log(`  [${ok ? "PASS" : "FAIL"}] ${label}`);
        if (ok) passed++;
      }
      console.log(`Chromium Worker protocol-level E2E across WT and WS passed ${passed}/${checks.length} checks`);
      if (passed !== checks.length) throw new Error("browser checks failed, harness exit " + exit + " " + harnessStderr);
    } finally {
      if (cdpPage) cdpPage.close();
      if (cdpBrowser) cdpBrowser.close();
      chrome.kill();
      pageServer.close();
      try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5 }); } catch (_) {}
    }
  } finally {
    if (harness.exitCode === null) harness.kill();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
