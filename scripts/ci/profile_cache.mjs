import { spawn } from "node:child_process";
import {
  copyFile,
  mkdtemp,
  readFile,
  stat,
  writeFile,
  mkdir,
  rm,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { join, resolve } from "node:path";
import { strict as assert } from "node:assert";
import { createServer } from "node:http";
const exe = resolve(process.argv[2]);
const root = await mkdtemp(join(tmpdir(), "obscura-test-"));
const profileA = join(root, "profile-a"),
  profileB = join(root, "Профиль B");
const trace = [];
const server = createServer((req, res) => {
  const path = req.url;
  trace.push(path);
  if (path.startsWith("/js/") || path === "/site/challenge.js") {
    const version = path.includes("v=2") ? "2" : "1";
    res.writeHead(200, {
      "content-type": "application/javascript; charset=utf-8",
      "cache-control": "public, max-age=3600",
      "set-cookie": "sample=do-not-replay; Path=/; HttpOnly",
      vary: "Accept-Encoding",
    });
    res.end(
      "globalThis.controlsLoaded=(globalThis.controlsLoaded||0)+1;globalThis.sampleVersion=" +
        version +
        ";",
    );
  } else {
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": "session=synthetic-cookie; Path=/; Max-Age=3600; HttpOnly",
    });
    const v = path.includes("new") ? "2" : "1";
    res.end(
      "<!doctype html><body><h1>Test</h1>" +
        Array.from(
          { length: 13 },
          (_, i) =>
            i === 0 && path === "/dynamic"
              ? '<script src="/site/challenge.js"></script>'
              : `<script src="/js/fixture-${i}.js?v=${i === 12 ? v : "1"}"></script>`,
        ).join("") +
        "</body>",
    );
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const site = "http://127.0.0.1:" + server.address().port;
async function trial(dir, paths, mode = "profile") {
  await mkdir(dir, { recursive: true });
  const ready = join(await mkdtemp(root + "/run-"), "ready.json");
  const env = { ...process.env, HOME: root, TMPDIR: root };
  const proc = spawn(
    exe,
    [
      "--allow-private-network",
      "serve",
      "--quiet",
      "--host",
      "127.0.0.1",
      "--port",
      "0",
      "--max-connections",
      "1",
      "--storage-dir",
      mode === "relative" ? "." : dir,
      "--ready-file",
      ready,
      ...(mode === "normal" ? [] : ["--cache-scripts"]),
    ],
    { env, stdio: ["ignore", "ignore", "inherit"], cwd: dir },
  );
  let ws;
  try {
    let conf;
    for (let i = 0; i < 650 && !conf; i++) {
      if (proc.exitCode !== null) break;
      await delay(30);
      try {
        conf = JSON.parse(await readFile(ready, "utf8"));
      } catch {}
    }
    assert(
      conf?.pid === proc.pid &&
        conf?.host === "127.0.0.1" &&
        conf.websocket_path === "/devtools/browser",
    );
    ws = new WebSocket("ws://127.0.0.1:" + conf.port + conf.websocket_path);
    await new Promise((ok, no) => {
      ws.onopen = ok;
      ws.onerror = no;
    });
    let id = 0,
      sessionId;
    const calls = new Map();
    const call = (method, params = {}) =>
      new Promise((ok, no) => {
        const n = ++id;
        const t = setTimeout(() => no(Error("timeout " + method)), 12000);
        calls.set(n, (r) => {
          clearTimeout(t);
          calls.delete(n);
          if (r.error) no(Error(method + " failed"));
          else ok(r.result);
        });
        ws.send(JSON.stringify({ id: n, method, params, sessionId }));
      });
    ws.onmessage = (e) => {
      const msg = JSON.parse(e.data);
      if (msg.id) return calls.get(msg.id)?.(msg);
      if (msg.method === "Target.attachedToTarget")
        sessionId = msg.params.sessionId;
    };
    const context =
      mode === "incognito" ? await call("Target.createBrowserContext") : {};
    if (mode === "incognito") assert(context.browserContextId);
    const t = await call("Target.createTarget", {
      url: "about:blank",
      ...context,
    });
    await delay(90);
    if (!sessionId)
      sessionId = (
        await call("Target.attachToTarget", {
          targetId: t.targetId,
          flatten: true,
        })
      ).sessionId;
    for (const d of ["Page.enable", "Network.enable", "Runtime.enable"])
      await call(d);
    if (mode === "disabled")
      await call("Network.setCacheDisabled", { cacheDisabled: true });
    const numbers = [];
    for (const p of paths) {
      const initial = trace.length;
      const nav = await call("Page.navigate", { url: site + p });
      assert(!nav.errorText);
      const value = await call("Runtime.evaluate", {
        expression:
          "JSON.stringify([window.controlsLoaded,window.sampleVersion])",
        returnByValue: true,
      });
      assert.deepEqual(JSON.parse(value.result.value), [
        13,
        p.includes("new") ? 2 : 1,
      ]);
      numbers.push(trace.length - initial);
    }
    if (mode === "profile" || mode === "relative") {
      await call("Network.flushScriptCache");
      const persisted = await stat(join(dir, "script-cache-v1.json"));
      assert(persisted.size > 0);
    }
    await new Promise((ok) => {
      ws.onclose = ok;
      ws.close();
    });
    if (mode === "disconnect") {
      // A slow filesystem may finish the atomic write after WebSocket close.
      const file = join(dir, "script-cache-v1.json");
      for (let i = 0; i < 100; i++) {
        if (await stat(file).catch(() => null)) break;
        await delay(30);
      }
      assert((await stat(file)).size > 0);
    }
    await delay(260);
    return numbers;
  } finally {
    ws?.close();
    if (proc.exitCode === null) {
      proc.kill();
      await new Promise((r) => {
        let t = setTimeout(() => {
          if (proc.exitCode === null) proc.kill("SIGKILL");
          r();
        }, 2000);
        proc.once("exit", () => {
          clearTimeout(t);
          r();
        });
      });
    }
  }
}
try {
  const a = await trial(profileA, ["/a", "/b"]);
  const b = await trial(profileA, ["/c", "/new1", "/new2"]);
  const c = await trial(profileB, ["/different"], "disconnect");
  const d = await trial(profileA, ["/new3"]);
  console.log(JSON.stringify({ a, b, c, d, requests: trace.length }));
  assert.deepEqual([a, b, c, d], [[14, 1], [1, 2, 1], [14], [1]]);
  assert.deepEqual(await trial(profileA, ["/dynamic", "/dynamic"]), [2, 2]);
  assert.deepEqual(await trial(profileA, ["/dynamic"]), [2]);
  assert.deepEqual(await trial(profileB, ["/restart"]), [1]);
  for (const mode of ["normal", "incognito", "disabled"]) {
    assert.deepEqual(
      await trial(profileA, ["/first", "/second"], mode),
      [14, 14],
      mode,
    );
  }
  assert.deepEqual(await trial(profileA, ["/enabled"]), [1]);
  const first = join(root, "first");
  const second = join(root, "second");
  await mkdir(second);
  assert.deepEqual(await trial(first, ["/a", "/b"], "relative"), [14, 1]);
  assert.deepEqual(await trial(first, ["/b"], "relative"), [1]);
  const cache = "script-cache-v1.json";
  await copyFile(join(first, cache), join(second, cache));
  assert.deepEqual(await trial(second, ["/c"], "relative"), [14]);
  const file = join(profileA, "script-cache-v1.json");
  const raw = await readFile(file, "utf8");
  assert(!/synthetic-cookie|do-not-replay|set-cookie|127\.0\.0\.1/i.test(raw));
  if (process.platform !== "win32")
    assert(((await stat(file)).mode & 0o077) === 0);
  await writeFile(file, "invalid");
  assert.deepEqual(await trial(profileA, ["/new4"]), [14]);
  assert.deepEqual(await trial(profileA, ["/new5"]), [1]);
  console.log(
    "PASS restart, version delta, isolation, cache settings, recovery and script execution",
  );
} finally {
  server.close();
  await rm(root, { recursive: true, force: true, maxRetries: 3 });
}
