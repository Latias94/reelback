#!/usr/bin/env node
// Real Headless Chromium <-> Native Rust WebTransport 3-Lane E2E Verification.
//
// Uses zero external npm dependencies (Node.js 22+ built-in WebSocket + fetch + Chrome DevTools Protocol).
// Verifies:
// 1. `CertBootstrapServer` HTTP `/cert-hash` CORS discovery + 14-day self-signed SHA-256 pinning.
// 2. Zero-COOP/COEP Dedicated Web Worker (`reelback_wt_worker.js`) launching `new WebTransport`
//    with `{ allowPooling: false, serverCertificateHashes: [...] }`.
// 3. Real QUIC bidirectional handshake + echoes across all 3 semantic lanes:
//    - Lane 0 (`UnreliableFast`): QUIC datagrams
//    - Lane 1 (`ReliableBulk`): 32 KiB payload over fixed long-lived bulk stream pool
//    - Lane 2 (`ReliableOrdered`): ordered control messages
// 4. Clean disconnect propagation to native server.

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

async function startStaticPageServer(workerJsPath, wtUrl, certUrl) {
  const workerJs = fs.readFileSync(workerJsPath, "utf8");
  const spyPrefix = `
const __OrigWT = self.WebTransport;
self.WebTransport = function(url, opts) {
  self.postMessage({
    type: "__wt_opts",
    allowPooling: opts && opts.allowPooling,
    hasHashes: Boolean(opts && opts.serverCertificateHashes && opts.serverCertificateHashes.length === 1),
  });
  return new __OrigWT(url, opts);
};
`;
  const servedWorkerJs = spyPrefix + "\n" + workerJs;

  const html = `<!doctype html>
<html><head><meta charset="utf-8"><title>Reelback WebTransport E2E</title></head>
<body>
<script>
window.__runE2E = async () => {
  const result = {
    crossOriginIsolated: Boolean(self.crossOriginIsolated),
    certValidDays: 0,
    allowPoolingForcedFalse: false,
    connectedBulkStreams: 0,
    maxUnreliable: 0,
    fastEchoOk: false,
    bulkEchoOk: false,
    orderedEchoOk: false,
    cleanCloseOk: false,
  };

  // 1. Fetch cert hash from CertBootstrapServer (exercises CORS from different localhost port).
  const certResp = await fetch(${JSON.stringify(certUrl)});
  if (!certResp.ok) throw new Error("cert-hash HTTP " + certResp.status);
  const certJson = await certResp.json();
  result.certValidDays = certJson.valid_days;
  const certHashBytes = new Uint8Array(certJson.sha256_bytes);
  if (certHashBytes.byteLength !== 32) throw new Error("expected 32-byte sha256_bytes");

  // 2. Spawn Dedicated Web Worker from same-origin /worker.js (zero COOP/COEP headers!).
  const worker = new Worker("/worker.js");

  const waitMsg = (predicate, label, timeoutMs = 10000) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout waiting for " + label)), timeoutMs);
    const onMsg = (ev) => {
      const data = ev.data;
      if (data && data.type === "__wt_opts") {
        result.allowPoolingForcedFalse = (data.allowPooling === false && data.hasHashes === true);
        return;
      }
      if (predicate(data)) {
        clearTimeout(timer);
        worker.removeEventListener("message", onMsg);
        resolve(data);
      }
    };
    worker.addEventListener("message", onMsg);
  });

  const connectedPromise = waitMsg((d) => d && (d.type === "connected" || d.type === "disconnected"), "connected");
  const auth = new TextEncoder().encode("chromium-e2e-token");
  worker.postMessage({
    type: "connect",
    url: ${JSON.stringify(wtUrl)},
    authPayload: auth.buffer,
    bulkStreams: 2,
    maxReliable: 256 * 1024,
    preferredBulkChunk: 16 * 1024,
    keepaliveIntervalMs: 1000,
    handshakeTimeoutMs: 8000,
    initialRxCredits: 64,
    serverCertificateHashes: [certHashBytes.buffer],
  }, [auth.buffer, certHashBytes.buffer]);

  const conn = await connectedPromise;
  if (conn.type !== "connected") {
    throw new Error("worker failed to connect: " + JSON.stringify(conn));
  }
  result.connectedBulkStreams = conn.bulkStreams;
  result.maxUnreliable = conn.maxUnreliable;

  // 3. Send & verify echo on ALL 3 lanes (0=Fast, 1=Bulk 32 KiB, 2=Ordered).
  const fastPayload = new TextEncoder().encode("lane0-fast-datagram-ping");
  const bulkPayload = new Uint8Array(32 * 1024);
  for (let i = 0; i < bulkPayload.length; i++) bulkPayload[i] = (i * 37) & 0xff;
  const ordPayload = new TextEncoder().encode("lane2-ordered-control-rpc");

  const fastPromise = waitMsg((d) => d && d.type === "message" && d.lane === 0, "lane0 echo");
  const bulkPromise = waitMsg((d) => d && d.type === "message" && d.lane === 1, "lane1 bulk echo");
  const ordPromise = waitMsg((d) => d && d.type === "message" && d.lane === 2, "lane2 ordered echo");

  const fCopy = fastPayload.slice();
  const bCopy = bulkPayload.slice();
  const oCopy = ordPayload.slice();
  worker.postMessage({ type: "send", lane: 0, payload: fCopy.buffer, isReplaceableSnapshot: false }, [fCopy.buffer]);
  worker.postMessage({ type: "send", lane: 1, payload: bCopy.buffer, isReplaceableSnapshot: false }, [bCopy.buffer]);
  worker.postMessage({ type: "send", lane: 2, payload: oCopy.buffer, isReplaceableSnapshot: false }, [oCopy.buffer]);

  const [fRes, bRes, oRes] = await Promise.all([fastPromise, bulkPromise, ordPromise]);
  const fGot = new Uint8Array(fRes.payload);
  const bGot = new Uint8Array(bRes.payload);
  const oGot = new Uint8Array(oRes.payload);

  result.fastEchoOk = (fGot.length === fastPayload.length && fGot.every((v, i) => v === fastPayload[i]));
  result.bulkEchoOk = (bGot.length === bulkPayload.length && bGot.every((v, i) => v === bulkPayload[i]));
  result.orderedEchoOk = (oGot.length === ordPayload.length && oGot.every((v, i) => v === ordPayload[i]));

  const discPromise = waitMsg((d) => d && d.type === "disconnected", "clean disconnect");
  worker.postMessage({ type: "disconnect", code: 0 });
  const disc = await discPromise;
  result.cleanCloseOk = (disc.kind === "local_close");
  worker.terminate();
  return result;
};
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
      this.ws.addEventListener("error", reject);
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
  console.log("[1/4] Building and starting native wt_e2e_harness...");
  const cargoArgs = ["run", "-p", "reelback-webtransport-native", "--example", "wt_e2e_harness"];
  const harness = spawn("cargo", cargoArgs, {
    cwd: ROOT,
    env: process.env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let harnessStderr = "";
  harness.stderr.on("data", (chunk) => { harnessStderr += chunk.toString("utf8"); });

  const info = await new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("wt_e2e_harness startup timeout\n" + harnessStderr)), 60000);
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
      reject(new Error(`wt_e2e_harness exited early (${code}): ${harnessStderr}`));
    });
  });
  console.log("  Native harness ready:", info);

  const workerJsPath = path.join(ROOT, "crates", "reelback-webtransport-web", "js", "reelback_wt_worker.js");
  const { server: pageServer, url: pageUrl } = await startStaticPageServer(workerJsPath, info.wt_url, info.cert_url);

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

  let cdpBrowser = null;
  let cdpPage = null;
  try {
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

    // Wait briefly for page script definition, then invoke window.__runE2E().
    await new Promise((r) => setTimeout(r, 400));
    console.log("[3/4] Running WebTransport 3-lane E2E inside real Chromium Dedicated Worker...");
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

    const checks = [
      ["crossOriginIsolated === false (zero COOP/COEP)", res.crossOriginIsolated === false],
      ["certValidDays === 14", res.certValidDays === 14],
      ["allowPooling === false + serverCertificateHashes", res.allowPoolingForcedFalse === true],
      ["connectedBulkStreams === 2", res.connectedBulkStreams === 2],
      ["maxUnreliable > 0", res.maxUnreliable > 0],
      ["Lane 0 UnreliableFast datagram echo", res.fastEchoOk === true],
      ["Lane 1 ReliableBulk 32 KiB stream echo", res.bulkEchoOk === true],
      ["Lane 2 ReliableOrdered stream echo", res.orderedEchoOk === true],
      ["clean close", res.cleanCloseOk === true],
    ];
    let failed = false;
    for (const [label, ok] of checks) {
      console.log(`  [${ok ? "PASS" : "FAIL"}] ${label}`);
      if (!ok) failed = true;
    }
    if (failed) process.exit(1);
    console.log("browser_wt_e2e.mjs: OK (real Headless Chromium <-> Native QUIC WebTransport 3-lane E2E passed)");
  } finally {
    if (cdpPage) cdpPage.close();
    if (cdpBrowser) cdpBrowser.close();
    chrome.kill();
    harness.kill();
    pageServer.close();
    setTimeout(() => {
      try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch (_) {}
    }, 300);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
