import { expect, test } from "@playwright/test";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { findLowContrastText } from "./textContrast";

const currentDir = path.dirname(fileURLToPath(import.meta.url));

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate port"));
        return;
      }
      const port = addr.port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHealthz(port: number, proc: ChildProcess, logChunks: string[]): Promise<void> {
  const deadline = performance.now() + 10_000;
  let lastProbe = "none";
  while (performance.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`agw exited early (${proc.exitCode}): ${logChunks.join("")}`);
    }
    try {
      const ok = await new Promise<boolean>((resolve) => {
        let settled = false;
        const finish = (v: boolean) => {
          if (!settled) {
            settled = true;
            resolve(v);
          }
        };
        const req = http.request(
          {
            agent: false,
            host: "127.0.0.1",
            port,
            path: "/healthz",
            method: "GET",
            headers: { Host: `localhost:${port}` },
          },
          (res) => {
            lastProbe = `status:${res.statusCode ?? "unknown"}`;
            res.resume();
            finish(res.statusCode === 200);
          },
        );
        req.setTimeout(1000, () => {
          lastProbe = "timeout";
          req.destroy();
          finish(false);
        });
        req.on("error", (err) => {
          lastProbe = `error:${err.message}`;
          finish(false);
        });
        req.end();
      });
      if (ok) return;
    } catch (err) {
      lastProbe = `throw:${err instanceof Error ? err.message : String(err)}`;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`agw did not become ready on port ${port} (lastProbe=${lastProbe}): ${logChunks.join("")}`);
}

test.describe("Milestone 0 browser isolation against compiled embedded SPA", () => {
  let agwPort = 0;
  let attackerPort = 0;
  let agwProc: ChildProcess | null = null;
  let attackerServer: http.Server | null = null;

  test.beforeAll(async () => {
    agwPort = await getFreePort();
    attackerPort = await getFreePort();

    const binPath = path.resolve(currentDir, "../../../bin/agw");
    const logChunks: string[] = [];
    agwProc = spawn(binPath, ["serve", "--port", String(agwPort)], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    agwProc.stdout?.on("data", (chunk) => logChunks.push(String(chunk)));
    agwProc.stderr?.on("data", (chunk) => logChunks.push(String(chunk)));
    await waitForHealthz(agwPort, agwProc, logChunks);

    attackerServer = http.createServer((req, res) => {
      if (req.url === "/frame") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body>
          <iframe id="victim" src="http://localhost:${agwPort}/"></iframe>
        </body></html>`);
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body>attacker-origin</body></html>");
    });

    await new Promise<void>((resolve) => {
      attackerServer!.listen(attackerPort, "127.0.0.1", () => resolve());
    });
  });

  test.afterAll(async () => {
    if (agwProc && agwProc.exitCode === null) {
      await new Promise<void>((resolve) => {
        agwProc!.once("exit", () => resolve());
        agwProc!.kill("SIGTERM");
        setTimeout(() => {
          if (agwProc && agwProc.exitCode === null) agwProc.kill("SIGKILL");
          resolve();
        }, 3000);
      });
    }
    if (attackerServer) {
      await new Promise<void>((resolve) => attackerServer!.close(() => resolve()));
    }
  });

  test("persists the theme and loads local font assets", async ({ page }) => {
    const fonts: string[] = [];
    page.on("response", response => {
      if (response.request().resourceType() === "font") {
        expect(response.headers()["content-type"]).toContain("woff2");
        fonts.push(response.url());
      }
    });
    await page.goto(`http://localhost:${agwPort}/`);
    await page.getByRole("button", { name: "Light theme" }).click();
    await page.reload();
    await expect(page.getByRole("button", { name: "Dark theme" })).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    expect(new Set(fonts).size).toBeGreaterThanOrEqual(2);
    expect(fonts.every(url => url.startsWith(`http://localhost:${agwPort}/assets/`))).toBe(true);
  });

  test("same-origin works, framing, cross-port, and cross-site calls are denied with untouched state", async ({ browser }) => {
    const context = await browser.newContext();
    const page = await context.newPage();

    const consoleErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });

    const privateApiPrefixes = [
      "/api/v1/projects",
      "/api/v1/board",
      "/api/v1/checkpoints",
      "/api/v1/search",
      "/api/v1/stats",
      "/api/v1/handoffs",
      "/api/v1/config-roots",
    ];
    let trackPrivateRequests = true;
    const unexpectedPrivateRequests: string[] = [];
    page.on("request", (req) => {
      if (!trackPrivateRequests) return;
      const pathname = new URL(req.url()).pathname;
      if (privateApiPrefixes.some((prefix) => pathname.startsWith(prefix))) {
        unexpectedPrivateRequests.push(pathname);
      }
    });

    // 1. Legitimate same-origin load + smoke mutation.
    await page.setViewportSize({ width: 1440, height: 900 });
    const rootResp = await page.goto(`http://localhost:${agwPort}/`, { waitUntil: "networkidle" });
    expect(rootResp?.status()).toBe(200);
    expect(rootResp?.headers()["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(rootResp?.headers()["x-frame-options"]).toBe("DENY");

    await expect(page.locator("h1")).toHaveText("Local Control Plane — Milestone 0");
    await page.keyboard.press("Control+k");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    const m0Hint = page.getByTestId("m0-unlock-hint");
    await expect(m0Hint).toBeVisible();
    await expect(m0Hint).toContainText("--enable-personal-reads");
    await expect(m0Hint).toContainText("--enable-work-reads");
    await expect(m0Hint).toContainText("agw project add");
    await expect(m0Hint).toContainText("agw config add");
    await expect(m0Hint).toContainText("agw stats add-root");

    for (const lockedLabel of ["Search", "Task Board", "Usage Stats", "Handoffs & Checkpoints", "Config Studio"]) {
      const btn = page.locator('nav[aria-label="Primary"]').getByRole("button", { name: new RegExp(lockedLabel) });
      await expect(btn).toBeDisabled();
      await expect(btn).toHaveAttribute("aria-disabled", "true");
    }

    await expect(page.getByTestId("smoke-count")).toHaveText("0");
    await page.getByRole("button", { name: "Run Smoke" }).click();
    await expect(page.getByTestId("smoke-result")).toContainText("smoke_count: 1");
    await expect(page.getByTestId("smoke-count")).toHaveText("1");

    // Navigating directly to any private hash in M0 mode must clamp to Overview and never call private APIs.
    for (const hash of ["#search", "#board", "#usage", "#handoffs", "#config"]) {
      await page.goto(`http://localhost:${agwPort}/${hash}`, { waitUntil: "networkidle" });
      await expect(page.locator('nav[aria-label="Primary"] a[aria-current="page"]')).toContainText("Overview");
      await expect(page.getByTestId("search-card")).toHaveCount(0);
      await expect(m0Hint).toBeVisible();
    }
    expect(unexpectedPrivateRequests).toEqual([]);

    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `M0 horizontal overflow at ${vp.width}`).toBe(false);
    }

    expect(consoleErrors).toEqual([]);
    trackPrivateRequests = false;

    // 2. Framing blocked by CSP frame-ancestors 'none' + X-Frame-Options: DENY.
    const framePage = await context.newPage();
    let frameAttempted = false;
    let frameBlockedOrDenied = false;
    framePage.on("request", (req) => {
      if (req.url() === `http://localhost:${agwPort}/`) frameAttempted = true;
    });
    framePage.on("requestfailed", (req) => {
      if (req.url() === `http://localhost:${agwPort}/`) frameBlockedOrDenied = true;
    });
    const frameResponsePromise = framePage
      .waitForResponse((r) => r.url() === `http://localhost:${agwPort}/`, { timeout: 5000 })
      .catch(() => null);
    await framePage.goto(`http://localhost:${attackerPort}/frame`, { waitUntil: "networkidle" });
    const frameResp = await frameResponsePromise;
    expect(frameAttempted).toBe(true);
    if (frameResp) {
      expect(frameResp.headers()["content-security-policy"]).toContain("frame-ancestors 'none'");
      expect(frameResp.headers()["x-frame-options"]).toBe("DENY");
      frameBlockedOrDenied = true;
    }
    expect(frameBlockedOrDenied).toBe(true);
    const victimHandle = await framePage.$("#victim");
    expect(victimHandle).not.toBeNull();
    const victimFrame = await victimHandle!.contentFrame();
    const victimURL = victimFrame?.url() ?? "";
    expect(victimURL).not.toBe(`http://localhost:${agwPort}/`);
    const victimHasApp = victimFrame
      ? (await victimFrame.locator("h1").count().catch(() => 0)) > 0
      : false;
    expect(victimHasApp).toBe(false);

    // 3. Cross-port (same-site: http://localhost:attackerPort) AND foreign cross-site (http://127.0.0.1:attackerPort) are blocked.
    for (const attackerHost of ["localhost", "127.0.0.1"]) {
      const attackPage = await context.newPage();
      await attackPage.goto(`http://${attackerHost}:${attackerPort}/attack`, { waitUntil: "load" });

      const attackResults = await attackPage.evaluate(async (targetPort: number) => {
        const results: Record<string, string> = {};
        const attempts: Array<[string, RequestInit]> = [
          ["simpleGet", { method: "GET" }],
          ["customGet", { method: "GET", headers: { "X-AGW-Request": "1" } }],
          ["simplePost", { method: "POST", headers: { "Content-Type": "text/plain" }, body: '{"message":"evil"}' }],
          [
            "customPost",
            {
              method: "POST",
              headers: { "Content-Type": "application/json", "X-AGW-Request": "1" },
              body: '{"message":"evil"}',
            },
          ],
        ];

        for (const [name, init] of attempts) {
          try {
            const r = await fetch(`http://localhost:${targetPort}/api/v1/${name.includes("Get") ? "health" : "smoke"}`, init);
            results[name] = `status:${r.status}`;
          } catch {
            results[name] = "blocked";
          }
        }
        return results;
      }, agwPort);

      for (const [name, outcome] of Object.entries(attackResults)) {
        expect(outcome, `${attackerHost} ${name} must not expose any readable response`).toBe("blocked");
      }
      await attackPage.close();
    }

    // 4. Same-origin zero-login M0 ceiling blocks private reads & CLI-only endpoints.
    const ceilingStatuses = await page.evaluate(async () => {
      const headers = { "X-AGW-Request": "1" };
      const getProjects = await fetch("/api/v1/projects", { headers });
      const getBoard = await fetch("/api/v1/board", { headers });
      const getSearch = await fetch("/api/v1/search?q=test", { headers });
      const getStats = await fetch("/api/v1/stats", { headers });
      const getHandoffs = await fetch("/api/v1/handoffs", { headers });
      const getConfigs = await fetch("/api/v1/config-roots", { headers });
      const postExport = await fetch("/api/v1/handoffs/export", {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: "{}",
      });
      const postRestore = await fetch("/api/v1/config-roots/cfg_0011223344556677/restore", {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body: "{}",
      });
      return {
        getProjects: getProjects.status,
        getBoard: getBoard.status,
        getSearch: getSearch.status,
        getStats: getStats.status,
        getHandoffs: getHandoffs.status,
        getConfigs: getConfigs.status,
        postExport: postExport.status,
        postRestore: postRestore.status,
      };
    });
    expect(ceilingStatuses.getProjects).toBe(403);
    expect(ceilingStatuses.getBoard).toBe(403);
    expect(ceilingStatuses.getSearch).toBe(403);
    expect(ceilingStatuses.getStats).toBe(403);
    expect(ceilingStatuses.getHandoffs).toBe(403);
    expect(ceilingStatuses.getConfigs).toBe(403);
    expect([403, 404]).toContain(ceilingStatuses.postExport);
    expect([403, 404]).toContain(ceilingStatuses.postRestore);

    // 5. Await a fresh same-origin GET /api/v1/health response and verify server-side smoke_count === 1.
    const healthRespPromise = page.waitForResponse(
      (r) => r.url() === `http://localhost:${agwPort}/api/v1/health` && r.request().method() === "GET",
    );
    await page.getByRole("button", { name: "Refresh Status" }).click();
    const healthResp = await healthRespPromise;
    expect(healthResp.status()).toBe(200);
    const healthBody = (await healthResp.json()) as { smoke_count: number };
    expect(healthBody.smoke_count).toBe(1);
    await expect(page.getByTestId("smoke-count")).toHaveText("1");
    await context.close();
  });
});

test.describe("Milestone 3 opt-in handoff preview and inert Markdown rendering", () => {
  let m3Port = 0;
  let m3Proc: ChildProcess | null = null;
  let tmpRoot = "";
  let m3Bin = "";
  let m3Env: NodeJS.ProcessEnv = {};
  let m3CheckpointID = "";

  test.beforeAll(async () => {
    m3Port = await getFreePort();
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "agw-m3-browser-"));
    const stateDir = path.join(tmpRoot, "state");
    const repoDir = path.join(tmpRoot, "repo");
    fs.mkdirSync(repoDir, { recursive: true });

    const gitEnv: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: "/nonexistent",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_NOSYSTEM: "1",
    };

    execFileSync("git", ["init", "-b", "main"], { cwd: repoDir, env: gitEnv });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: repoDir, env: gitEnv });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repoDir, env: gitEnv });
    fs.writeFileSync(path.join(repoDir, "README.md"), "# M3 Browser Test\n", "utf8");
    fs.writeFileSync(
      path.join(repoDir, "TODO.md"),
      "# Phase 2A\n- [ ] Ship task board `README.md` <img src=x onerror=\"window.__boardxss=1\">\n- [x] Verify board spec\n",
      "utf8",
    );
    execFileSync("git", ["add", "README.md", "TODO.md"], { cwd: repoDir, env: gitEnv });
    execFileSync("git", ["commit", "-m", "initial commit"], { cwd: repoDir, env: gitEnv });

    fs.appendFileSync(path.join(repoDir, "README.md"), "Pending changes\n");
    const binPath = path.resolve(currentDir, "../../../bin/agw");
    const cliEnv = { ...process.env, AGW_STATE_DIR: stateDir };

    const cfgDir = path.join(tmpRoot, "cfg-root");
    fs.mkdirSync(path.join(cfgDir, "agents"), { recursive: true });
    fs.writeFileSync(path.join(cfgDir, "agents", "rule.md"), "# Config\n<script>window.__cfgxss=1</script>\n", "utf8");
    fs.chmodSync(path.join(cfgDir, "agents", "rule.md"), 0o644);
    fs.writeFileSync(path.join(cfgDir, ".env"), "SECRET=abc\n", "utf8");
    fs.chmodSync(path.join(cfgDir, ".env"), 0o600);
    const configRoot = JSON.parse(execFileSync(
      binPath,
      ["config", "add", "--scope", "personal", "--tool", "kiro-cli", "--path", cfgDir, "--include-glob", "**", "--json"],
      { env: cliEnv, encoding: "utf8" },
    )) as { id: string };

    const projRaw = execFileSync(
      binPath,
      ["project", "add", "--scope", "personal", "--name", "m3-demo", "--path", repoDir, "--agent", "codex-cli", "--agent", "claude-code", "--config-root", configRoot.id, "--json"],
      { env: cliEnv, encoding: "utf8" },
    );
    const proj = JSON.parse(projRaw) as { id: string };

    const notesPayload = JSON.stringify({
      objective: "#### Deep Heading\n\n#tag #123 #\n\n<script>window.__xss=1</script><img src=x onerror=\"window.__xss=2\">",
      requirements: { list_state: "provided", items: [
        { text: "Retain this requirement", provenance: "document" },
        { text: "Edit this requirement", provenance: "agent" },
      ] },
      next_steps: ["verify inert markdown"],
    });
    const chkRaw = execFileSync(
      binPath,
      ["checkpoint", "create", "--project", proj.id, "--task", "PROJ-99", "--notes-json", notesPayload, "--json"],
      { env: cliEnv, encoding: "utf8" },
    );
    m3CheckpointID = (JSON.parse(chkRaw) as { id: string }).id;
    m3Bin = binPath;
    m3Env = cliEnv;
    execFileSync(
      binPath,
      ["handoff", "preview", "--project", proj.id, "--task", "PROJ-99", "--source-agent", "codex-cli", "--target-agent", "claude-code", "--mode", "quick", "--json"],
      { env: cliEnv, encoding: "utf8" },
    );

    const todayISO = new Date().toISOString().slice(0, 10);
    const pLogsDir = path.join(tmpRoot, "personal-usage-logs");
    fs.mkdirSync(pLogsDir, { recursive: true });
    fs.writeFileSync(
      path.join(pLogsDir, "usage.jsonl"),
      `{"timestamp":"${todayISO}T08:00:00Z","session_id":"p-sess-1","model":"claude-sonnet-4","prompt":"SECRET_PROMPT_LEAK","usage":{"input_tokens":321,"output_tokens":123}}\n`,
      "utf8",
    );
    execFileSync(
      binPath,
      ["stats", "add-root", "--scope", "personal", "--tool", "claude-code", "--path", pLogsDir, "--label", "p-usage", "--json"],
      { env: cliEnv, encoding: "utf8" },
    );

    const wLogsDir = path.join(tmpRoot, "work-usage-logs");
    fs.mkdirSync(wLogsDir, { recursive: true });
    fs.writeFileSync(
      path.join(wLogsDir, "work.jsonl"),
      `{"timestamp":"${todayISO}T08:00:00Z","session_id":"w-sess-1","model":"hidden-work-model","usage":{"input_tokens":9999,"output_tokens":8888}}\n`,
      "utf8",
    );
    execFileSync(
      binPath,
      ["stats", "add-root", "--scope", "work", "--tool", "codex-cli", "--path", wLogsDir, "--label", "hidden-work-usage", "--json"],
      { env: cliEnv, encoding: "utf8" },
    );

    const workRepoDir = path.join(tmpRoot, "work-repo");
    fs.mkdirSync(workRepoDir, { recursive: true });
    execFileSync("git", ["init", "-b", "main"], { cwd: workRepoDir, env: gitEnv });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: workRepoDir, env: gitEnv });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: workRepoDir, env: gitEnv });
    fs.writeFileSync(path.join(workRepoDir, "README.md"), "# Hidden Work Repo\n", "utf8");
    fs.writeFileSync(path.join(workRepoDir, "TODO.md"), "- [ ] secret-work-board-item\n", "utf8");
    execFileSync("git", ["add", "README.md", "TODO.md"], { cwd: workRepoDir, env: gitEnv });
    execFileSync("git", ["commit", "-m", "init work"], { cwd: workRepoDir, env: gitEnv });
    execFileSync(
      binPath,
      ["project", "add", "--scope", "work", "--name", "hidden-work-secret-proj", "--path", workRepoDir, "--agent", "kiro-cli", "--classification", "sensitive", "--json"],
      { env: cliEnv, encoding: "utf8" },
    );
    const workCfgDir = path.join(tmpRoot, "work-cfg-root");
    fs.mkdirSync(path.join(workCfgDir, "agents"), { recursive: true });
    fs.writeFileSync(path.join(workCfgDir, "agents", "work-only.md"), "# Work Only\n", "utf8");
    execFileSync(
      binPath,
      ["config", "add", "--scope", "work", "--tool", "kiro-cli", "--path", workCfgDir, "--include-glob", "**", "--json"],
      { env: cliEnv, encoding: "utf8" },
    );

    const logChunks: string[] = [];
    m3Proc = spawn(binPath, ["serve", "--port", String(m3Port), "--enable-personal-reads"], {
      env: cliEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    m3Proc.stdout?.on("data", (chunk) => logChunks.push(String(chunk)));
    m3Proc.stderr?.on("data", (chunk) => logChunks.push(String(chunk)));
    await waitForHealthz(m3Port, m3Proc, logChunks);
  });

  test.afterAll(async () => {
    if (m3Proc && m3Proc.exitCode === null) {
      await new Promise<void>((resolve) => {
        m3Proc!.once("exit", () => resolve());
        m3Proc!.kill("SIGTERM");
        setTimeout(() => {
          if (m3Proc && m3Proc.exitCode === null) m3Proc.kill("SIGKILL");
          resolve();
        }, 3000);
      });
    }
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  test("palette opens by keyboard and jumps to a view", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Command palette" });
    await expect(palette).toBeVisible();
    await page.keyboard.press("Control+k");
    await expect(palette).toBeVisible();
    await expect(page.locator("[style], style")).toHaveCount(0);
    await palette.getByLabel("Find a view or search records").fill("PROJ-99");
    await expect(palette.getByRole("button", { name: /PROJ-99/ })).toBeVisible();
    await palette.getByLabel("Find a view or search records").fill("zzzz-no-match");
    await expect(palette.getByText("No matching views or records.")).toBeVisible();
    await palette.getByLabel("Find a view or search records").fill("");
    await palette.getByRole("button", { name: "Usage Stats" }).click();
    await expect(page.getByTestId("usage-stats-card")).toBeVisible();
    expect(errors).toEqual([]);
  });

  test("renders opt-in M3 UI, inert hash/heading/XSS Markdown, with zero overflow at desktop and split viewports", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();

    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => {
      errors.push(`pageerror:${err.message}`);
    });

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });

    await expect(page.locator("h1")).toHaveText("Overview");
    await expect(page.getByText("Opt-In HTTP Scope (personal)")).toBeVisible();
    await expect(page.locator("aside")).toContainText("v0.3");
    await expect(page.getByTestId("m0-unlock-hint")).toHaveCount(0);

    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Handoffs & Checkpoints" }).click();
    const preview = page.getByTestId("safe-markdown-preview");
    await expect(preview).toBeVisible();
    await expect(preview).toContainText("Deep Heading");
    await expect(preview).toContainText("#tag #123 #");
    await expect(preview).toContainText('&lt;script&gt;window.__xss=1&lt;/script&gt;&lt;img src=x onerror="window.__xss=2"&gt;');
    await expect(preview.locator("script, img")).toHaveCount(0);

    const xssVal = await page.evaluate(() => (window as { __xss?: unknown }).__xss);
    expect(xssVal).toBeUndefined();

    // Desktop 1440x900 horizontal overflow check
    const desktopOverflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(desktopOverflow).toBe(false);

    // Split-screen 768x900 horizontal overflow check
    await page.setViewportSize({ width: 768, height: 900 });
    const splitOverflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(splitOverflow).toBe(false);

    expect(errors).toEqual([]);
    await context.close();
  });

  test("SafeMarkdownPreview handles line-start hashes, empty headings, and raw HTML without hanging", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();

    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => {
      errors.push(`pageerror:${err.message}`);
    });

    await page.route("**/api/v1/handoffs", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          handoffs: [
            {
              id: "hof_0011223344556677",
              handoff_kind: "normal",
              created_at: "2026-11-26T00:00:00Z",
              project_id: "proj_0011223344556677",
              task_id: "task_0011223344556677",
              task_ref: "PROJ-100",
              scope: "personal",
              classification: "personal",
              source_agent: "codex-cli",
              target_agent: "claude-code",
              mode: "quick",
              estimated_tokens: 42,
              markdown_preview:
                "#### Deep Heading\n\n####\n#123\n#tag\n#\n\n<script>window.__xss=1</script><img src=x onerror=\"window.__xss=2\">\n",
              omitted_sections: [],
              capture_warnings: [],
            },
          ],
        }),
      });
    });

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Handoffs & Checkpoints" }).click();

    const preview = page.getByTestId("safe-markdown-preview");
    await expect(preview).toBeVisible();
    await expect(preview).toContainText("Deep Heading");
    await expect(preview).toContainText("#### #123 #tag #");
    await expect(preview).toContainText('<script>window.__xss=1</script><img src=x onerror="window.__xss=2">');
    await expect(preview.locator("script, img")).toHaveCount(0);

    const xssVal = await page.evaluate(() => (window as { __xss?: unknown }).__xss);
    expect(xssVal).toBeUndefined();
    expect(errors).toEqual([]);
    await context.close();
  });

  test("checkpoint notes form saves with revision check and surfaces stale-revision conflicts", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      // The deliberate 409 produces one browser-logged resource error; anything else is a failure.
      if (msg.type() === "error" && !msg.text().includes("409")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Handoffs & Checkpoints" }).click();
    await page.getByRole("tab", { name: "Checkpoints & notes" }).click();
    await expect(page.getByTestId("checkpoint-notes-revision")).toHaveText("1");

    // 1. Successful edit: 1 -> 2, persisted across reload.
    await page.getByLabel("Objective", { exact: true }).fill("Edited via SPA form");
    await page.getByLabel("Requirements item 2 (agent)").fill("Edited requirement");
    const steps = page.getByLabel("Next steps (one per line)");
    await steps.fill("first step");
    await steps.press("End");
    await steps.press("Enter");
    await steps.pressSequentially("second step");

    // Keep the response pending so selection, edits and reload cannot race the save.
    let releaseResponse!: () => void;
    const gate = new Promise<void>((resolve) => { releaseResponse = resolve; });
    const notesURL = `**/checkpoints/${m3CheckpointID}/notes`;
    await page.route(notesURL, async (route) => {
      await gate;
      await route.continue();
    }, { times: 1 });
    const pending = page.waitForRequest((req) => req.method() === "PUT" && req.url().endsWith("/notes"));
    await page.getByRole("button", { name: "Save notes" }).click();
    const request = await pending;
    try {
      expect(request.postDataJSON().advisory_notes.requirements.items).toEqual([
        { text: "Retain this requirement", provenance: "document" },
        { text: "Edited requirement", provenance: "user" },
      ]);
      expect(request.postDataJSON().advisory_notes.next_steps).toEqual(["first step", "second step"]);
      await expect(page.getByLabel("Checkpoint", { exact: true })).toBeDisabled();
      await expect(page.getByLabel("Objective", { exact: true })).toBeDisabled();
      await expect(page.getByRole("button", { name: "Reload" })).toBeDisabled();
    } finally {
      releaseResponse();
    }
    await expect(page.getByTestId("notes-save-status")).toContainText("notes_revision 2");
    await expect(page.getByTestId("checkpoint-notes-revision")).toHaveText("2");
    await page.reload({ waitUntil: "networkidle" });
    await page.getByRole("tab", { name: "Checkpoints & notes" }).click();
    await expect(page.getByTestId("checkpoint-notes-revision")).toHaveText("2");
    await expect(page.getByLabel("Objective", { exact: true })).toHaveValue("Edited via SPA form");

    // 2. Out-of-band CLI edit (2 -> 3) makes the SPA's revision stale -> 409 conflict.
    const cliNotes = JSON.stringify({ objective: "Edited via CLI" });
    execFileSync(
      m3Bin,
      ["checkpoint", "notes", "--id", m3CheckpointID, "--expected-revision", "2", "--notes-json", cliNotes, "--json"],
      { env: m3Env, encoding: "utf8" },
    );
    await page.getByLabel("Objective", { exact: true }).fill("Stale SPA edit");
    await page.getByRole("button", { name: "Save notes" }).click();
    await expect(page.getByTestId("notes-save-error")).toContainText("Conflict");
    await page.getByRole("button", { name: "Reload" }).click();
    await expect(page.getByTestId("checkpoint-notes-revision")).toHaveText("3");
    await expect(page.getByLabel("Objective", { exact: true })).toHaveValue("Edited via CLI");

    // 3. Layout at desktop and split viewports.
    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow at ${vp.width}`).toBe(false);
    }
    expect(errors).toEqual([]);
    await context.close();
  });

  test("Config Studio renders read-only root ownership, blocks mandatory exclusions, and displays file content inertly", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Config Studio" }).click();
    const filesList = page.getByTestId("config-studio-files");
    await expect(filesList).toBeVisible();
    await expect(filesList).toContainText("agents/rule.md");
    await expect(filesList).toContainText(".env");
    await expect(filesList).toContainText("excluded by mandatory runtime/secret policy");

    await page.getByRole("button", { name: "Inspect" }).first().click();
    const contentPre = page.getByTestId("config-file-content");
    await expect(contentPre).toBeVisible();
    await expect(contentPre).toContainText("<script>window.__cfgxss=1</script>");
    const cfgXSS = await page.evaluate(() => (window as { __cfgxss?: unknown }).__cfgxss);
    expect(cfgXSS).toBeUndefined();

    const snapPanel = page.getByTestId("config-snapshots-panel");
    await expect(snapPanel).toBeVisible();
    await page.getByLabel("Snapshot reason").fill('<img src=x onerror="window.__snapxss=1">');
    await page.getByRole("button", { name: "Create Snapshot" }).click();
    await expect(snapPanel).toContainText("snap_");
    await expect(snapPanel).toContainText('<img src=x onerror="window.__snapxss=1">');
    const snapXSS = await page.evaluate(() => (window as { __snapxss?: unknown }).__snapxss);
    expect(snapXSS).toBeUndefined();

    await page.getByRole("tab", { name: "Unified diff", exact: true }).click();
    await page.getByRole("tab", { name: "Restore preview", exact: true }).click();
    const restorePanel = page.getByTestId("config-restore-preview-panel");
    await expect(restorePanel).toBeVisible();
    await page.getByRole("button", { name: "Preview Restore" }).click();
    const restoreRes = page.getByTestId("config-restore-preview-result");
    await expect(restoreRes).toBeVisible();
    await expect(restoreRes).toContainText("rst_");
    await expect(restoreRes).toContainText("agw config restore --execute --preview-id");

    // Creating a newer snapshot invalidates the previous restore preview and command.
    await page.getByLabel("Snapshot reason").fill("second snapshot");
    await page.getByRole("button", { name: "Create Snapshot" }).click();
    await expect(page.getByTestId("config-restore-preview-result")).toHaveCount(0);

    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow at ${vp.width}`).toBe(false);
    }
    expect(errors).toEqual([]);
    await context.close();
  });

  test("Milestone 8 scope isolation, accessibility landmarks, heading order, and keyboard focus semantics", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    let expected403Count = 0;
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        if (msg.text().includes("403")) {
          expected403Count += 1;
          return;
        }
        errors.push(`console:${msg.text()}`);
      }
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });

    // Work scope remains completely isolated when only --enable-personal-reads is active.
    const bodyText = await page.locator("body").innerText();
    expect(bodyText).not.toContain("hidden-work-secret-proj");
    expect(bodyText).not.toContain("work-cfg-root");

    const scopeStatuses = await page.evaluate(async () => {
      const headers = { "X-AGW-Request": "1" };
      const proj = await fetch("/api/v1/projects?scope=work", { headers });
      const board = await fetch("/api/v1/board?scope=work", { headers });
      const search = await fetch("/api/v1/search?q=test&scope=work", { headers });
      const stats = await fetch("/api/v1/stats?scope=work", { headers });
      const cfgs = await fetch("/api/v1/config-roots?scope=work", { headers });
      const hofs = await fetch("/api/v1/handoffs?scope=work", { headers });
      return { proj: proj.status, board: board.status, search: search.status, stats: stats.status, cfgs: cfgs.status, hofs: hofs.status };
    });
    expect(scopeStatuses).toEqual({ proj: 403, board: 403, search: 403, stats: 403, cfgs: 403, hofs: 403 });
    expect(expected403Count).toBeLessThanOrEqual(6);

    // Landmark, current-page navigation, and sequential heading hierarchy checks.
    await expect(page.locator("header")).toHaveCount(1);
    await expect(page.locator('nav[aria-label="Primary"]')).toHaveCount(1);
    await expect(page.locator('nav[aria-label="Primary"] a[aria-current="page"]')).toHaveCount(1);
    await expect(page.locator("main")).toHaveCount(1);
    const headings = await page.evaluate(() =>
      Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6")).map((el) => Number(el.tagName.slice(1))),
    );
    expect(headings.length).toBeGreaterThanOrEqual(2);
    expect(headings[0]).toBe(1);
    expect(headings.filter((l) => l === 1).length).toBe(1);
    for (let i = 1; i < headings.length; i++) {
      expect(headings[i] - headings[i - 1], "heading level must not skip upward").toBeLessThanOrEqual(1);
    }

    // Keyboard Tab traversal reaches interactive controls with visible :focus-visible rings.
    const focusTargets = [
      { tag: "A", textContains: "Overview" },
      { tag: "A", textContains: "Search" },
      { tag: "A", textContains: "Task Board" },
      { tag: "A", textContains: "Usage Stats" },
      { tag: "A", textContains: "Handoffs & Checkpoints" },
      { tag: "A", textContains: "Config Studio" },
      { tag: "BUTTON", textContains: "Light theme" },
      { tag: "BUTTON", textContains: "Command palette" },
      { tag: "BUTTON", textContains: "Refresh Status" },
      { tag: "BUTTON", textContains: "Refresh Git status" },
      { tag: "BUTTON", textContains: "Start Handoff" },
      { tag: "BUTTON", textContains: "Open Board" },
      { tag: "BUTTON", textContains: "Handoff · PROJ-99" },
      { tag: "SUMMARY", textContains: "Loopback diagnostics" },
    ];
    for (const target of focusTargets) {
      await page.keyboard.press("Tab");
      const focused = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el) return null;
        const style = getComputedStyle(el);
        return {
          tag: el.tagName,
          text: el.textContent?.trim() ?? "",
          ariaLabel: el.getAttribute("aria-label") ?? "",
          focusVisible: el.matches(":focus-visible"),
          boxShadow: style.boxShadow,
          outlineStyle: style.outlineStyle,
        };
      });
      expect(focused).not.toBeNull();
      expect(focused!.tag).toBe(target.tag);
      if (target.textContains) {
        expect(focused!.text).toContain(target.textContains);
      }
      if (target.ariaLabel) {
        expect(focused!.ariaLabel).toBe(target.ariaLabel);
      }
      expect(focused!.focusVisible).toBe(true);
      expect(focused!.boxShadow !== "none" || focused!.outlineStyle !== "none").toBe(true);
    }

    // Both desktop and split-screen viewports render cleanly with zero horizontal overflow.
    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow at ${vp.width}`).toBe(false);
    }

    expect(errors).toEqual([]);
    await context.close();
  });

  test("Phase 2A read-only Task Board renders checklists, filters safely, and enforces scope isolation", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Task Board" }).click();

    const boardCard = page.getByTestId("task-board-card");
    await expect(boardCard).toBeVisible();
    await expect(boardCard).toContainText("m3-demo");
    await expect(boardCard).toContainText("PROJ-99");
    await expect(boardCard).toContainText("TODO.md");
    await expect(boardCard).toContainText("Ship task board");
    await expect(boardCard).toContainText("Verify board spec");
    await expect(boardCard).not.toContainText("secret-work-board-item");
    await expect(boardCard).not.toContainText("hidden-work-secret-proj");

    await boardCard.getByRole("button", { name: "Project details" }).first().click();
    const drawer = page.getByRole("dialog", { name: "Project details" });
    await expect(drawer).toContainText("Registration revision");
    await expect(drawer).toContainText("codex-cli");
    await expect(drawer.locator("[style], style")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(drawer).toHaveCount(0);
    await boardCard.getByRole("button", { name: "Project details" }).first().click();
    await drawer.getByRole("button", { name: /^cfg_/ }).click();
    await expect(page.getByTestId("config-studio-files")).toContainText("agents/rule.md");
    await page.getByRole("link", { name: "Task Board" }).click();
    const compare = boardCard.getByRole("checkbox", { name: "Compare Git changes" });
    await expect(compare).not.toBeChecked();
    await expect(boardCard).not.toContainText("Changed in Git:");
    await compare.check();
    await expect(boardCard).toContainText("Changed in Git: README.md");
    await expect(boardCard).toContainText("Git scan complete");
    await expect(boardCard).not.toContainText("secret-work-board-item");
    await compare.uncheck();
    await expect(boardCard).not.toContainText("Changed in Git:");

    const xssFired = await page.evaluate(() => Boolean((window as unknown as { __boardxss?: unknown }).__boardxss));
    expect(xssFired).toBe(false);

    await boardCard.getByLabel("Board scope").selectOption("personal");
    await boardCard.getByLabel("Board project").selectOption({ label: "m3-demo" });
    await boardCard.getByLabel("Board classification").selectOption("sensitive");
    await expect(boardCard).toContainText("No projects or tasks match");
    await expect(boardCard).not.toContainText("PROJ-99");
    await boardCard.getByLabel("Board classification").selectOption("personal");
    await expect(boardCard).toContainText("PROJ-99");

    // Filter to Open only -> done item hidden, open item remains.
    await boardCard.getByRole("button", { name: "Open", exact: true }).click();
    await expect(boardCard).toContainText("Ship task board");
    await expect(boardCard).not.toContainText("Verify board spec");

    // Filter to Done only -> open item hidden, done item remains.
    await boardCard.getByRole("button", { name: "Done", exact: true }).click();
    await expect(boardCard).toContainText("Verify board spec");
    await expect(boardCard).not.toContainText("Ship task board");

    // Reset to All and verify zero overflow at desktop and split-screen viewports.
    await boardCard.getByRole("button", { name: "All", exact: true }).click();
    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow at ${vp.width}`).toBe(false);
    }

    expect(errors).toEqual([]);
    await context.close();
  });

  test("Phase 2C offline UsageStatsCard aggregates personal logs, toggles window, and isolates work scope", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Usage Stats" }).click();

    const statsCard = page.getByTestId("usage-stats-card");
    await expect(statsCard).toBeVisible();
    await expect(statsCard.locator("dl > div").filter({ hasText: "Active roots" })).toContainText("1/1");
    await expect(statsCard.locator("dl > div").filter({ hasText: "Input tokens" })).toContainText("321");
    await expect(statsCard.locator("dl > div").filter({ hasText: "Output tokens" })).toContainText("123");
    await expect(statsCard).toContainText("claude-code");
    await expect(statsCard).not.toContainText("hidden-work-model");
    await expect(statsCard).not.toContainText("hidden-work-usage");
    await expect(statsCard).not.toContainText("SECRET_PROMPT_LEAK");

    await expect(statsCard.getByRole("img", { name: "Tokens by tool" })).toBeVisible();
    await expect(statsCard.getByRole("img", { name: "Daily tokens (UTC)" })).toBeVisible();
    await statsCard.getByLabel("Usage scope").selectOption("personal");
    await statsCard.getByRole("button", { name: "7d", exact: true }).click();
    await expect(statsCard.getByRole("button", { name: "7d", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(statsCard.locator("dl > div").filter({ hasText: "Input tokens" })).toContainText("321");
    await expect(statsCard.locator("dl > div").filter({ hasText: "Output tokens" })).toContainText("123");

    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow at ${vp.width}`).toBe(false);
    }

    expect(errors).toEqual([]);
    await context.close();
  });

  test("Phase 3A SearchCard searches enabled scope, filters kinds, escapes XSS, and avoids horizontal overflow", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    await page.locator('nav[aria-label="Primary"]').getByRole("link", { name: "Search" }).click();

    const searchCard = page.getByTestId("search-card");
    await expect(searchCard).toBeVisible();

    const input = searchCard.getByLabel("Search Workbench");
    await input.fill("board");
    await searchCard.getByRole("button", { name: "Search", exact: true }).click();

    const results = searchCard.getByTestId("search-results");
    await expect(results).toBeVisible();
    await expect(results).toContainText("Ship task board");
    await expect(results).not.toContainText("secret-work-board-item");
    await expect(results).not.toContainText("hidden-work-secret-proj");

    const tasksBtn = searchCard.getByRole("button", { name: "Tasks", exact: true });
    await tasksBtn.click();
    await expect(tasksBtn).toHaveAttribute("aria-pressed", "true");

    const allBtn = searchCard.getByRole("button", { name: "All", exact: true });
    await allBtn.click();
    await expect(allBtn).toHaveAttribute("aria-pressed", "true");

    // Verify any script-like checklist text is rendered as escaped text, never executed.
    await input.fill("boardxss");
    await searchCard.getByRole("button", { name: "Search", exact: true }).click();
    await expect(results).toContainText("boardxss");
    const xssFired = await page.evaluate(() => Boolean((window as unknown as { __boardxss?: unknown }).__boardxss));
    expect(xssFired).toBe(false);

    for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
      await page.setViewportSize(vp);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow at ${vp.width}`).toBe(false);
    }

    await results.getByRole("button", { name: /Ship task board/ }).click();
    await expect(page.getByLabel("Board project")).not.toHaveValue("");
    await expect(page.getByLabel("Filter task board")).not.toHaveValue("");
    await expect(page.getByTestId("task-board-card")).toContainText("Ship task board");
    expect(errors).toEqual([]);
    await context.close();
  });

  test("Sidebar navigation switches across all views with aria-current, heading order, and zero overflow", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.addInitScript(() => {
      const issues: string[] = [];
      (window as unknown as { styleIssues: string[] }).styleIssues = issues;
      document.addEventListener("securitypolicyviolation", event => issues.push(event.effectiveDirective));
      new MutationObserver(records => {
        for (const change of records) {
          if (change.type === "attributes" || [...change.addedNodes].some(node =>
            node instanceof Element && (node.matches("style,[style]") || node.querySelector("style,[style]")))) {
            issues.push("Inline style mutation");
          }
        }
      }).observe(document, { attributes: true, attributeFilter: ["style"], childList: true, subtree: true });
    });
    await page.goto(`http://localhost:${m3Port}/`, { waitUntil: "networkidle" });
    const nav = page.locator('nav[aria-label="Primary"]');

    const views: Array<{ label: string; hash: string; marker: string }> = [
      { label: "Search", hash: "#search", marker: '[data-testid="search-card"]' },
      { label: "Task Board", hash: "#board", marker: '[data-testid="task-board-card"]' },
      { label: "Usage Stats", hash: "#usage", marker: '[data-testid="usage-stats-card"]' },
      { label: "Handoffs & Checkpoints", hash: "#handoffs", marker: '[data-testid="safe-markdown-preview"]' },
      { label: "Config Studio", hash: "#config", marker: '[data-testid="config-studio-files"]' },
      { label: "Overview", hash: "#overview", marker: '[data-testid="overview-projects"]' },
    ];
    const matrixControls = new Map([
      ["#overview", { region: "overview-projects", control: page.getByRole("button", { name: "Refresh Git status" }) }],
      ["#board", { region: "task-board-card", control: page.getByRole("button", { name: "Refresh Git status" }) }],
      ["#config", { region: "config-studio-card", control: page.getByLabel("Config Root") }],
      ["#usage", { region: "usage-stats-card", control: page.getByLabel("Usage scope") }],
    ]);

    for (const theme of ["dark", "light"]) {
      if (theme === "light") await page.getByRole("button", { name: "Light theme" }).click();
      for (const view of views) {
        await nav.getByRole("link", { name: view.label }).click();
        await expect(nav.locator('a[aria-current="page"]')).toHaveCount(1);
        await expect(nav.locator('a[aria-current="page"]')).toContainText(view.label);
        expect(new URL(page.url()).hash).toBe(view.hash);
        await expect(page.locator(view.marker)).toBeVisible();

        const headings = await page.evaluate(() =>
          Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6")).map((el) => Number(el.tagName.slice(1))),
        );
        expect(headings[0]).toBe(1);
        expect(headings.filter((l) => l === 1).length).toBe(1);
        for (let i = 1; i < headings.length; i++) {
          expect(headings[i] - headings[i - 1], `heading level skip in ${view.label}`).toBeLessThanOrEqual(1);
        }

        for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
          await page.setViewportSize(vp);
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
          expect(overflow, `horizontal overflow in ${view.label} at ${vp.width}`).toBe(false);
          const check = matrixControls.get(view.hash);
          if (check) {
            const { region, control } = check;
            await expect(control).toBeEnabled();
            await control.focus();
            await page.keyboard.press("Tab");
            await expect(page.locator(`[data-testid="${region}"] :focus-visible`)).toHaveCount(1);
            const contrastFailures = await findLowContrastText(page, `[data-testid="${region}"] :is(button,p,h2,h3,h4,dt,dd,th,td)`);
            expect(contrastFailures, `text contrast in ${view.label} (${theme}) at ${vp.width}`).toEqual([]);
          }
        }
        await expect(page.locator("[style], style")).toHaveCount(0);
        await page.setViewportSize({ width: 1440, height: 900 });
      }

    }
    expect(await page.evaluate(() => (window as unknown as { styleIssues: string[] }).styleIssues)).toEqual([]);
    expect(errors).toEqual([]);
    await context.close();
  });
  test("refresh drops records from a previous scope while the new list is pending", async ({ page }) => {
    let narrowed = false;
    let releaseList!: () => void;
    const pendingList = new Promise<void>(resolve => { releaseList = resolve; });
    await page.route("**/api/v1/health", async route => {
      await route.fulfill({ json: { status: "ok", instance_id: "fixture", smoke_count: 0,
        enabled_read_scopes: narrowed ? ["personal"] : ["personal", "work"] } });

    });
    await page.route("**/api/v1/handoffs", async route => {
      if (narrowed) {
        await pendingList;
        await route.fulfill({ json: { handoffs: [] } });
      } else {
        await route.fulfill({ json: { handoffs: [{ id: "fixture", task_ref: "SCOPE", scope: "work",
          classification: "internal", handoff_kind: "normal", markdown_preview: "Prior scope record" }] } });
      }
    });
    await page.goto(`http://localhost:${m3Port}/#handoffs`);
    await expect(page.getByTestId("safe-markdown-preview")).toHaveText("Prior scope record");
    narrowed = true;
    try {
      await page.getByRole("button", { name: "Refresh Status" }).click();
      await expect(page.getByText("Opt-In HTTP Scope (personal)", { exact: true })).toBeVisible();
      await expect(page.getByText("Prior scope record")).toHaveCount(0);
    } finally { releaseList(); }
  });

  test("creates a checkpoint, previews its handoff, and recovers a task", async ({ page }) => {
    await page.goto(`http://localhost:${m3Port}/#handoffs`);
    await page.getByRole("tab", { name: "Checkpoints & notes" }).click();
    const objective = page.getByLabel("Objective", { exact: true });
    await objective.fill("Unsaved checkpoint draft");
    await page.getByRole("tab", { name: "Switch Agent / Create Handoff", exact: true }).click();
    await page.getByRole("tab", { name: "Checkpoints & notes" }).click();
    await expect(objective).toHaveValue("Unsaved checkpoint draft");
    await page.getByLabel("Task reference").fill("UI-CAPTURE");
    await page.getByRole("button", { name: "Create checkpoint", exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: "Created checkpoint" })).toBeVisible();
    await expect(objective).toHaveValue("Unsaved checkpoint draft");
    const checkpoint = page.getByLabel("Checkpoint", { exact: true });
    const createdID = await checkpoint.locator("option").filter({ hasText: "UI-CAPTURE" }).getAttribute("value");
    expect(createdID).toBeTruthy();
    await checkpoint.selectOption(createdID!);
    await objective.fill("Notes for the new checkpoint");
    await page.getByRole("button", { name: "Save notes" }).click();
    await expect(page.getByTestId("checkpoint-notes-revision")).toHaveText("1");
    await objective.fill("Revised notes for the new checkpoint");
    await page.getByRole("button", { name: "Save notes" }).click();
    await expect(page.getByTestId("checkpoint-notes-revision")).toHaveText("2");
    await page.getByRole("tab", { name: "Switch Agent / Create Handoff", exact: true }).click();
    await page.getByRole("button", { name: "Continue to Step 2" }).click();
    await page.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    await page.getByRole("button", { name: "Adjust route & notes" }).click();
    await page.getByRole("button", { name: "Recover from Dirty Git State" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Recovered handoff" })).toBeVisible();
    await expect(page.getByLabel("Redaction report")).toHaveCount(0);
  });

  test("Slice 5B: 3-step wizard auto-captures checkpoint, merges quick notes, and pins preview", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let previewPayload: Record<string, unknown> | null = null;
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      previewPayload = route.request().postDataJSON() as Record<string, unknown>;
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await expect(wizard).toBeVisible();
    await wizard.getByLabel("Task reference").fill("WIZARD-AUTO");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();

    await wizard.getByRole("radio", { name: /Quick/ }).check();
    await wizard.getByLabel("Quick objective (optional)").fill("Auto-captured wizard objective");
    await wizard.getByLabel("Quick next steps (optional, one per line)").fill("step one\nstep two");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    await expect(page.getByTestId("safe-markdown-preview")).toContainText("Auto-captured wizard objective");
    await expect(page.getByTestId("safe-markdown-preview")).toContainText("step one");
    await expect(page.getByTestId("safe-markdown-preview")).toContainText("step two");
    await expect(page.getByTestId("handoff-preview-card")).toContainText("agw handoff export --handoff hof_");
    expect(previewPayload).not.toBeNull();
    expect(previewPayload!["mode"]).toBe("quick");
    expect(String(previewPayload!["source_checkpoint_id"] ?? "")).toMatch(/^chk_/);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: preserves draft on 409 conflict and reuses pinned checkpoint across preview retries", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("409") && !msg.text().includes("500")) {
        errors.push(`console:${msg.text()}`);
      }
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let checkpointCreates = 0;
    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() === "POST") checkpointCreates += 1;
      await route.continue();
    });
    await page.route("**/api/v1/checkpoints/*/notes", async (route) => {
      await route.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "conflict" }) });
    }, { times: 1 });
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "simulated preview failure" }) });
    }, { times: 1 });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-409");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Draft to preserve across 409");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    await expect(page.getByTestId("handoff-notes-conflict")).toBeVisible();
    await expect(wizard.getByRole("button", { name: "Resume handoff preview" })).toBeDisabled();
    await expect(wizard.getByLabel("Quick objective (optional)")).toHaveValue("Draft to preserve across 409");
    expect(checkpointCreates).toBe(1);

    await wizard.getByRole("button", { name: "Reload latest checkpoint" }).click();
    await expect(page.getByTestId("handoff-notes-conflict")).toHaveCount(0);
    await expect(wizard.getByRole("button", { name: "Resume handoff preview" })).toBeEnabled();
    await expect(wizard.getByLabel("Quick objective (optional)")).toHaveValue("Draft to preserve across 409");

    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(wizard.getByText("simulated preview failure")).toBeVisible();
    expect(checkpointCreates).toBe(1);

    await wizard.getByRole("button", { name: "Dismiss & allow new preview" }).click();
    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    expect(checkpointCreates).toBe(1);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: preserves structured lists across real CLI 409 conflict on existing checkpoint", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("409")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let currentRev = 0;
    page.on("response", async (res) => {
      if (res.url().includes("/api/v1/projects/proj_") && res.request().method() === "GET" && res.status() === 200) {
        try {
          const body = (await res.json()) as { checkpoints?: Array<{ id: string; notes?: { notes_revision: number } }> };
          const target = body.checkpoints?.find((c) => c.id === m3CheckpointID);
          if (target?.notes) currentRev = target.notes.notes_revision;
        } catch {
          // ignore if page closes
        }
      }
    });

    let putPayload: { advisory_notes?: { requirements?: { items?: Array<{ text: string; provenance: string }> } } } | null = null;
    await page.route(`**/api/v1/checkpoints/${m3CheckpointID}/notes`, async (route) => {
      if (route.request().method() === "PUT") {
        putPayload = route.request().postDataJSON() as typeof putPayload;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByRole("button", { name: "PROJ-99" }).click();
    await wizard.getByLabel("Source checkpoint").selectOption(m3CheckpointID);
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Wizard objective after real 409");

    // Out-of-band CLI edit bumps notes_revision so the wizard's expected revision is stale.
    const cliBumpNotes = {
      objective: "CLI bump before wizard save",
      requirements: {
        list_state: "provided",
        items: [{ text: "CLI retained requirement", provenance: "document" }],
      },
    };
    execFileSync(
      m3Bin,
      ["checkpoint", "notes", "--id", m3CheckpointID, "--expected-revision", String(currentRev), "--notes-json", JSON.stringify(cliBumpNotes), "--json"],
      { env: m3Env, encoding: "utf8" },
    );

    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByTestId("handoff-notes-conflict")).toBeVisible();
    await expect(wizard.getByRole("button", { name: "Resume handoff preview" })).toBeDisabled();
    await expect(wizard.getByLabel("Quick objective (optional)")).toHaveValue("Wizard objective after real 409");

    await wizard.getByRole("button", { name: "Reload latest checkpoint" }).click();
    await expect(page.getByTestId("handoff-notes-conflict")).toHaveCount(0);
    await expect(wizard.getByRole("button", { name: "Resume handoff preview" })).toBeEnabled();

    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    await expect(page.getByTestId("safe-markdown-preview")).toContainText("Wizard objective after real 409");
    expect(putPayload?.advisory_notes?.requirements?.items).toEqual([
      { text: "CLI retained requirement", provenance: "document" },
    ]);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: reconciles lost preview responses and labels stored handoffs as unscanned", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let interceptedProjectID = "";
    let interceptedCheckpointID = "";
    let failReconcileFetch = true;
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      const body = route.request().postDataJSON() as { project_id?: string; source_checkpoint_id?: string } | null;
      interceptedProjectID = body?.project_id ?? "";
      interceptedCheckpointID = body?.source_checkpoint_id ?? "";
      await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "dropped response" }) });
    }, { times: 1 });
    await page.route("**/api/v1/handoffs", async (route) => {
      if (interceptedProjectID && route.request().method() === "GET") {
        if (failReconcileFetch) {
          failReconcileFetch = false;
          await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "handoffs list unavailable" }) });
          return;
        }
        const res = await route.fetch();
        const data = (await res.json()) as { handoffs?: Array<Record<string, unknown>> };
        const existing = data.handoffs ?? [];
        const injected = {
          id: "hof_deadbeef00112233",
          handoff_kind: "normal",
          created_at: new Date().toISOString(),
          project_id: interceptedProjectID,
          task_id: "task_0011223344556677",
          task_ref: "WIZARD-RECONCILE",
          source_checkpoint_id: interceptedCheckpointID,
          scope: "personal",
          classification: "personal",
          source_agent: "codex-cli",
          target_agent: "claude-code",
          mode: "standard",
          estimated_tokens: 55,
          markdown_preview: "# Reconciled Handoff\n\nPersisted despite dropped response.",
          omitted_sections: [],
          capture_warnings: [],
        };
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ handoffs: [injected, ...existing] }) });
        return;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-RECONCILE");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    await expect(page.getByTestId("handoff-reconcile-banner")).toBeVisible();
    await expect(wizard.getByRole("button", { name: "Check stored records" })).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    await wizard.getByRole("button", { name: "Check stored records" }).click();
    await expect(page.getByTestId("handoff-reconcile-banner").getByRole("button", { name: "Inspect hof_deadbeef00112233" })).toBeVisible();
    await page.getByTestId("handoff-reconcile-banner").getByRole("button", { name: "Inspect hof_deadbeef00112233" }).click();
    await expect(page.getByTestId("handoff-unscanned-notice")).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    await expect(page.getByTestId("handoff-preview-card")).toContainText("WIZARD-RECONCILE");

    await wizard.getByRole("button", { name: "Dismiss & allow new preview" }).click();
    await expect(page.getByTestId("handoff-reconcile-banner")).toHaveCount(0);
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeEnabled();
    expect(errors).toEqual([]);
  });

  test("Slice 5B: blocks auto-capture until checkpoint lookup succeeds and survives list refresh failure", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let checkpointCreates = 0;
    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() === "POST") checkpointCreates += 1;
      await route.continue();
    });
    let failLookup = true;
    await page.route("**/api/v1/projects/proj_*", async (route) => {
      if (failLookup) {
        await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "lookup down" }) });
        return;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-LOOKUP");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await expect(wizard.getByRole("button", { name: "Generate handoff preview" })).toBeDisabled();
    expect(checkpointCreates).toBe(0);

    failLookup = false;
    await wizard.getByRole("button", { name: "Retry lookup" }).click();
    await expect(wizard.getByRole("button", { name: "Generate handoff preview" })).toBeEnabled();

    await page.route("**/api/v1/handoffs", async (route) => {
      await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: "list refresh failed" }) });
    }, { times: 1 });

    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    await expect(wizard.getByRole("button", { name: "Start another handoff" })).toBeEnabled();
    expect(errors).toEqual([]);
  });

  test("Slice 5B: invalidates private wizard state on scope narrowing and server-instance changes", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let scopes = ["personal", "work"];
    let instanceID = "inst-1";
    let releasePreview!: () => void;
    const previewGate = new Promise<void>((resolve) => { releasePreview = resolve; });
    let releaseCheckpoint!: () => void;
    const checkpointGate = new Promise<void>((resolve) => { releaseCheckpoint = resolve; });
    let followUpMutations = 0;

    await page.route("**/api/v1/health", async (route) => {
      await route.fulfill({ json: { status: "ok", instance_id: instanceID, smoke_count: 0, enabled_read_scopes: scopes } });
    });
    await page.route("**/api/v1/projects", async (route) => {
      const list = scopes.includes("work")
        ? [
            { id: "proj_0000000000000001", name: "work-repo", scope: "work", repo_path: "/tmp/w", git_common_dir: "/tmp/w/.git", default_classification: "internal", policy_revision: 1, registration_revision: 1, allowed_agents: ["codex-cli", "claude-code"], config_root_ids: [] },
            { id: "proj_0000000000000002", name: "personal-repo", scope: "personal", repo_path: "/tmp/p", git_common_dir: "/tmp/p/.git", default_classification: "personal", policy_revision: 1, registration_revision: 1, allowed_agents: ["codex-cli", "claude-code"], config_root_ids: [] },
          ]
        : [
            { id: "proj_0000000000000002", name: "personal-repo", scope: "personal", repo_path: "/tmp/p", git_common_dir: "/tmp/p/.git", default_classification: "personal", policy_revision: 1, registration_revision: 1, allowed_agents: ["codex-cli", "claude-code"], config_root_ids: [] },
          ];
      await route.fulfill({ json: { projects: list } });
    });
    await page.route("**/api/v1/projects/proj_0000000000000001", async (route) => {
      await route.fulfill({ json: { project: { id: "proj_0000000000000001", name: "work-repo", scope: "work" }, checkpoints: [{ id: "chk_0000000000000001", project_id: "proj_0000000000000001", task_ref: "WORK-1", scope: "work", notes: null }] } });
    });
    await page.route("**/api/v1/projects/proj_0000000000000002", async (route) => {
      await route.fulfill({ json: { project: { id: "proj_0000000000000002", name: "personal-repo", scope: "personal" }, checkpoints: [] } });
    });
    await page.route("**/api/v1/handoffs", async (route) => {
      await route.fulfill({ json: { handoffs: [] } });
    });
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      if (scopes.includes("work")) {
        await previewGate;
        await route.fulfill({
          status: 201,
          json: {
            handoff: { id: "hof_0000000000000099", handoff_kind: "normal", created_at: new Date().toISOString(), project_id: "proj_0000000000000001", task_id: "task_0000000000000001", task_ref: "WORK-1", scope: "work", classification: "internal", source_agent: "codex-cli", target_agent: "claude-code", mode: "standard", estimated_tokens: 10, markdown_preview: "WORK-SECRET-PREVIEW", omitted_sections: [], capture_warnings: [] },
            redaction_report: { id: "red_0000000000000099", handoff_id: "hof_0000000000000099", scan_outcome: "passed", blocked_by_policy: false, block_reasons: null, findings: null },
          },
        });
        return;
      }
      followUpMutations += 1;
      await route.fulfill({ status: 400, json: { error: "unexpected follow-up" } });
    });
    await page.route("**/api/v1/checkpoints", async (route) => {
      await checkpointGate;
      await route.fulfill({ status: 201, json: { checkpoint: { id: "chk_0000000000000002", project_id: "proj_0000000000000002", task_ref: "INST-1", scope: "personal", notes: null } } });
    });
    await page.route("**/api/v1/checkpoints/*/notes", async (route) => {
      followUpMutations += 1;
      await route.fulfill({ status: 400, json: { error: "unexpected follow-up" } });
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WORK-1");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    scopes = ["personal"];
    await page.getByRole("button", { name: "Refresh Status" }).click();
    await expect(page.getByText("Opt-In HTTP Scope (personal)", { exact: true })).toBeVisible();
    releasePreview();

    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("WORK-SECRET-PREVIEW");
    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("hof_0000000000000099");

    // Instance change while POST /checkpoints is in flight must drop stale response and send zero follow-up mutations.
    await wizard.getByLabel("Task reference").fill("INST-1");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Should not follow up");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    instanceID = "inst-2";
    await page.getByRole("button", { name: "Refresh Status" }).click();
    await expect(wizard.getByLabel("Task reference")).toHaveValue("");
    releaseCheckpoint();
    await page.waitForTimeout(150);
    expect(followUpMutations).toBe(0);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: tracks per-field quick notes, deliberate clears, concurrent untouched-field 409, and ambiguous PUT", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("409") && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let currentRev = 0;
    page.on("response", async (res) => {
      if (res.url().includes("/api/v1/projects/proj_") && res.request().method() === "GET" && res.status() === 200) {
        try {
          const body = (await res.json()) as { checkpoints?: Array<{ id: string; notes?: { notes_revision: number } }> };
          const target = body.checkpoints?.find((c) => c.id === m3CheckpointID);
          if (target?.notes) currentRev = target.notes.notes_revision;
        } catch {
          // ignore
        }
      }
    });

    const putPayloads: Array<Record<string, unknown>> = [];
    let simulateAmbiguousPut = false;
    let previewPosts = 0;
    await page.route(`**/api/v1/checkpoints/${m3CheckpointID}/notes`, async (route) => {
      if (route.request().method() === "PUT") {
        if (simulateAmbiguousPut) {
          simulateAmbiguousPut = false;
          execFileSync(
            m3Bin,
            ["checkpoint", "notes", "--id", m3CheckpointID, "--expected-revision", String(currentRev), "--notes-json", JSON.stringify({ objective: "Different concurrent server edit" }), "--json"],
            { env: m3Env, encoding: "utf8" },
          );
          await route.fulfill({ status: 500, json: { error: "dropped put response" } });
          return;
        }
        putPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
      }
      await route.continue();
    });
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      previewPosts += 1;
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByRole("button", { name: "PROJ-99" }).click();
    await wizard.getByLabel("Source checkpoint").selectOption(m3CheckpointID);
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();

    // 1. Edit ONLY Quick objective while CLI concurrently updates next_steps + requirements.
    await wizard.getByLabel("Quick objective (optional)").fill("Edited objective only");
    execFileSync(
      m3Bin,
      ["checkpoint", "notes", "--id", m3CheckpointID, "--expected-revision", String(currentRev), "--notes-json", JSON.stringify({
        objective: "CLI objective",
        next_steps: ["CLI concurrent step"],
        requirements: { list_state: "provided", items: [{ text: "CLI concurrent req", provenance: "document" }] },
      }), "--json"],
      { env: m3Env, encoding: "utf8" },
    );

    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByTestId("handoff-notes-conflict")).toBeVisible();
    await wizard.getByRole("button", { name: "Reload latest checkpoint" }).click();
    await expect(wizard.getByLabel("Quick objective (optional)")).toHaveValue("Edited objective only");
    await expect(wizard.getByLabel("Quick next steps (optional, one per line)")).toHaveValue("CLI concurrent step");

    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    const mergedAfter409 = putPayloads[putPayloads.length - 1]?.["advisory_notes"] as { objective: string; next_steps: string[]; requirements: { items: Array<{ text: string; provenance: string }> } };
    expect(mergedAfter409.objective).toBe("Edited objective only");
    expect(mergedAfter409.next_steps).toEqual(["CLI concurrent step"]);
    expect(mergedAfter409.requirements.items).toEqual([{ text: "CLI concurrent req", provenance: "document" }]);

    // 2. Deliberate clear of Quick objective sends objective: "".
    await wizard.getByRole("button", { name: "Adjust route & notes" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    const clearedPayload = putPayloads[putPayloads.length - 1]?.["advisory_notes"] as { objective: string; next_steps: string[] };
    expect(clearedPayload.objective).toBe("");
    expect(clearedPayload.next_steps).toEqual(["CLI concurrent step"]);

    // 3. Ambiguous PUT (500) with concurrent revision bump for different text must NOT clear draft or post preview.
    await wizard.getByRole("button", { name: "Adjust route & notes" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Ambiguous PUT draft");
    simulateAmbiguousPut = true;
    const postsBeforeAmbiguousPut = previewPosts;
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByTestId("handoff-notes-conflict")).toBeVisible();
    await expect(wizard.getByLabel("Quick objective (optional)")).toHaveValue("Ambiguous PUT draft");
    expect(previewPosts).toBe(postsBeforeAmbiguousPut);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: reconciles only attributable preview results and gates repeat POSTs across selection changes", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let interceptedProjectID = "";
    let interceptedCheckpointID = "";
    let phase = 0;
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      const body = route.request().postDataJSON() as { project_id?: string; source_checkpoint_id?: string } | null;
      interceptedProjectID = body?.project_id ?? "";
      interceptedCheckpointID = body?.source_checkpoint_id ?? "";
      await route.fulfill({ status: 500, json: { error: "dropped preview" } });
    }, { times: 1 });
    await page.route("**/api/v1/handoffs", async (route) => {
      if (interceptedProjectID && route.request().method() === "GET") {
        phase += 1;
        const base = {
          created_at: new Date().toISOString(),
          project_id: interceptedProjectID,
          task_id: "task_0011223344556677",
          task_ref: "WIZARD-ATTR",
          source_checkpoint_id: interceptedCheckpointID,
          scope: "personal",
          classification: "personal",
          source_agent: "codex-cli",
          target_agent: "claude-code",
          mode: "standard",
          estimated_tokens: 40,
          markdown_preview: "# Candidate",
          omitted_sections: [],
          capture_warnings: [],
        };
        if (phase === 1) {
          // Non-attributable candidates: wrong checkpoint, recovery, wrong mode, wrong target_agent.
          await route.fulfill({
            json: {
              handoffs: [
                { ...base, id: "hof_00000000000000a0", handoff_kind: "normal", source_checkpoint_id: "chk_ffffffffffffffff" },
                { ...base, id: "hof_00000000000000a1", handoff_kind: "recovery" },
                { ...base, id: "hof_00000000000000a2", handoff_kind: "normal", mode: "quick" },
                { ...base, id: "hof_00000000000000a3", handoff_kind: "normal", target_agent: "kiro-cli" },
              ],
            },
          });
          return;
        }
        if (phase === 2) {
          await route.fulfill({ status: 500, json: { error: "lookup unavailable" } });
          return;
        }
        if (phase === 3) {
          await route.fulfill({ json: { handoffs: [] } });
          return;
        }
        await route.fulfill({
          json: { handoffs: [{ ...base, id: "hof_00000000000000a4", handoff_kind: "normal", markdown_preview: "# Attributable Preview" }] },
        });
        return;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-ATTR");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    await expect(page.getByTestId("handoff-reconcile-banner")).toBeVisible();
    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("hof_00000000000000a1");
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    // Changing task reference must NOT clear the unresolved reconcile gate.
    await wizard.getByRole("button", { name: "Back to Step 1" }).click();
    await wizard.getByLabel("Task reference").fill("OTHER-TASK");
    await expect(page.getByTestId("handoff-reconcile-banner")).toBeVisible();
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    // Phase 2: unavailable lookup -> stays gated.
    await wizard.getByRole("button", { name: "Check stored records" }).click();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    // Phase 3: empty lookup -> stays gated.
    await wizard.getByRole("button", { name: "Check stored records" }).click();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    // Phase 4: delayed attributable handoff -> candidate shown, explicit inspect required, still gated until dismissed.
    await wizard.getByRole("button", { name: "Check stored records" }).click();
    await expect(page.getByTestId("handoff-reconcile-banner").getByRole("button", { name: "Inspect hof_00000000000000a4" })).toBeVisible();
    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("hof_00000000000000a4");
    await page.getByTestId("handoff-reconcile-banner").getByRole("button", { name: "Inspect hof_00000000000000a4" }).click();
    await expect(page.getByTestId("handoff-unscanned-notice")).toBeVisible();
    await expect(page.getByTestId("handoff-preview-card")).toContainText("hof_00000000000000a4");
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    await wizard.getByRole("button", { name: "Dismiss & allow new preview" }).click();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeEnabled();
    expect(errors).toEqual([]);
  });

  test("Slice 5B: preserves ambiguous checkpoint capture across Retry lookup and omits source_checkpoint_id on implicit-latest", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let checkpointCreates = 0;
    let failImmediateLookup = false;
    let createdAmbiguousID = "";
    const previewPayloads: Array<Record<string, unknown>> = [];

    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() === "POST") {
        checkpointCreates += 1;
        const body = route.request().postDataJSON() as { project_id: string; task_ref: string };
        const raw = execFileSync(
          m3Bin,
          ["checkpoint", "create", "--project", body.project_id, "--task", body.task_ref, "--json"],
          { env: m3Env, encoding: "utf8" },
        );
        createdAmbiguousID = (JSON.parse(raw) as { id: string }).id;
        failImmediateLookup = true;
        await route.fulfill({ status: 500, json: { error: "dropped create response" } });
        return;
      }
      await route.continue();
    }, { times: 1 });
    await page.route("**/api/v1/projects/proj_*", async (route) => {
      if (failImmediateLookup) {
        failImmediateLookup = false;
        await route.fulfill({ status: 500, json: { error: "lookup failed right after capture" } });
        return;
      }
      await route.continue();
    });
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      previewPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-AMBIG-CHK");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    await expect(wizard.getByRole("button", { name: "Retry lookup" })).toBeVisible();
    await wizard.getByRole("button", { name: "Retry lookup" }).click();
    await expect(page.getByTestId("handoff-capture-reconcile-banner").getByRole("button", { name: `Use checkpoint ${createdAmbiguousID}` })).toBeVisible();
    await page.getByTestId("handoff-capture-reconcile-banner").getByRole("button", { name: `Use checkpoint ${createdAmbiguousID}` }).click();
    await expect(wizard.getByRole("button", { name: "Resume handoff preview" })).toBeEnabled();
    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();

    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    expect(checkpointCreates).toBe(1);
    expect(previewPayloads[0]?.["source_checkpoint_id"]).toBe(createdAmbiguousID);

    // Ordinary implicit-latest path omits source_checkpoint_id.
    await wizard.getByRole("button", { name: "Start another handoff" }).click();
    await wizard.getByRole("button", { name: "PROJ-99" }).click();
    await wizard.getByLabel("Source checkpoint").selectOption("");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    expect("source_checkpoint_id" in (previewPayloads[1] ?? {})).toBe(false);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: reconciles saved handoff after redaction 409 and preserves pending reconciliation across dirty Git recovery", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("409")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let interceptedProjectID = "";
    let interceptedCheckpointID = "";
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      const body = route.request().postDataJSON() as { project_id?: string; source_checkpoint_id?: string } | null;
      interceptedProjectID = body?.project_id ?? "";
      interceptedCheckpointID = body?.source_checkpoint_id ?? "";
      await route.fulfill({ status: 409, json: { error: "redaction policy 409 after handoff persisted" } });
    }, { times: 1 });
    await page.route("**/api/v1/handoffs", async (route) => {
      if (interceptedProjectID && route.request().method() === "GET") {
        const res = await route.fetch();
        const data = (await res.json()) as { handoffs?: Array<Record<string, unknown>> };
        const persisted = {
          id: "hof_0000000000000409",
          handoff_kind: "normal",
          created_at: new Date().toISOString(),
          project_id: interceptedProjectID,
          task_id: "task_0011223344556677",
          task_ref: "WIZARD-REDACT-409",
          source_checkpoint_id: interceptedCheckpointID,
          scope: "personal",
          classification: "personal",
          source_agent: "codex-cli",
          target_agent: "claude-code",
          mode: "standard",
          estimated_tokens: 48,
          markdown_preview: "# Persisted Before Redaction 409",
          omitted_sections: [],
          capture_warnings: [],
        };
        await route.fulfill({ json: { handoffs: [persisted, ...(data.handoffs ?? [])] } });
        return;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-REDACT-409");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    await expect(page.getByTestId("handoff-reconcile-banner")).toBeVisible();
    await expect(page.getByTestId("handoff-reconcile-banner").getByRole("button", { name: "Inspect hof_0000000000000409" })).toBeVisible();
    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("hof_0000000000000409");
    await page.getByTestId("handoff-reconcile-banner").getByRole("button", { name: "Inspect hof_0000000000000409" }).click();
    await expect(page.getByTestId("handoff-unscanned-notice")).toBeVisible();
    await expect(page.getByTestId("handoff-preview-card")).toContainText("hof_0000000000000409");
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    // Recovery must NOT silently unlock pending preview reconciliation.
    await wizard.getByRole("button", { name: "Recover from Dirty Git State" }).click();
    await expect(wizard.getByRole("status").filter({ hasText: "Recovered handoff" })).toBeVisible();
    await wizard.getByRole("button", { name: "Adjust route & notes" }).click();
    await expect(page.getByTestId("handoff-reconcile-banner")).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    await wizard.getByRole("button", { name: "Dismiss & allow new preview" }).click();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeEnabled();
    expect(errors).toEqual([]);
  });

  test("Slice 5B: requires explicit selection for concurrent/stale handoffs and empty-before-delayed or concurrent checkpoints", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    // 1. Concurrent same-input handoffs must NOT auto-select; stale timestamp must be ignored.
    let interceptedProjectID = "";
    let interceptedCheckpointID = "";
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      const body = route.request().postDataJSON() as { project_id?: string; source_checkpoint_id?: string } | null;
      interceptedProjectID = body?.project_id ?? "";
      interceptedCheckpointID = body?.source_checkpoint_id ?? "";
      await route.fulfill({ status: 500, json: { error: "dropped concurrent preview" } });
    }, { times: 1 });
    await page.route("**/api/v1/handoffs", async (route) => {
      if (interceptedProjectID && route.request().method() === "GET") {
        const now = Date.now();
        const base = {
          handoff_kind: "normal",
          project_id: interceptedProjectID,
          task_id: "task_0011223344556677",
          task_ref: "WIZARD-CONCURRENT-HOF",
          source_checkpoint_id: interceptedCheckpointID,
          scope: "personal",
          classification: "personal",
          source_agent: "codex-cli",
          target_agent: "claude-code",
          mode: "standard",
          estimated_tokens: 45,
          markdown_preview: "# Candidate",
          omitted_sections: [],
          capture_warnings: [],
        };
        await route.fulfill({
          json: {
            handoffs: [
              { ...base, id: "hof_0000000000000c01", created_at: new Date(now + 100).toISOString(), markdown_preview: "# Concurrent 1" },
              { ...base, id: "hof_0000000000000c02", created_at: new Date(now + 200).toISOString(), markdown_preview: "# Concurrent 2" },
              { ...base, id: "hof_0000000000000old", created_at: new Date(now - 60_000).toISOString(), markdown_preview: "# Stale" },
            ],
          },
        });
        return;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-CONCURRENT-HOF");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    const banner = page.getByTestId("handoff-reconcile-banner");
    await expect(banner).toBeVisible();
    await expect(banner.getByRole("button", { name: "Inspect hof_0000000000000c01" })).toBeVisible();
    await expect(banner.getByRole("button", { name: "Inspect hof_0000000000000c02" })).toBeVisible();
    await expect(banner.getByRole("button", { name: "Inspect hof_0000000000000old" })).toHaveCount(0);
    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("Concurrent 1");
    await banner.getByRole("button", { name: "Inspect hof_0000000000000c02" }).click();
    await expect(page.getByTestId("handoff-preview-card")).toContainText("Concurrent 2");
    await expect(page.getByTestId("handoff-unscanned-notice")).toBeVisible();
    await wizard.getByRole("button", { name: "Dismiss & allow new preview" }).click();
    await page.unroute("**/api/v1/handoffs");
    await page.unroute("**/api/v1/handoffs/preview");

    // 2. Ambiguous checkpoint capture: empty read before delayed write, then concurrent checkpoints -> never auto-creates a 2nd checkpoint.
    let checkpointPosts = 0;
    let projectReadPhase = 0;
    let delayedChk: Record<string, unknown> | null = null;
    let concurrentChk: Record<string, unknown> | null = null;
    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() === "POST") {
        checkpointPosts += 1;
        const body = route.request().postDataJSON() as { project_id: string; task_ref: string };
        const raw = execFileSync(
          m3Bin,
          ["checkpoint", "create", "--project", body.project_id, "--task", body.task_ref, "--json"],
          { env: m3Env, encoding: "utf8" },
        );
        delayedChk = JSON.parse(raw) as Record<string, unknown>;
        concurrentChk = {
          ...delayedChk,
          id: "chk_ffffffff00000002",
          capture_started_at: new Date(Date.now() + 500).toISOString(),
        };
        await route.fulfill({ status: 500, json: { error: "dropped checkpoint create" } });
        return;
      }
      await route.continue();
    });
    await page.route("**/api/v1/projects/proj_*", async (route) => {
      if (checkpointPosts > 0) {
        projectReadPhase += 1;
        const res = await route.fetch();
        const data = (await res.json()) as { project: unknown; checkpoints?: Array<Record<string, unknown>> };
        if (projectReadPhase === 1) {
          // Immediate lookup fails.
          await route.fulfill({ status: 500, json: { error: "immediate lookup failed" } });
          return;
        }
        if (projectReadPhase === 2) {
          // First Retry lookup sees empty read before delayed write lands.
          await route.fulfill({
            json: {
              project: data.project,
              checkpoints: (data.checkpoints ?? []).filter((c) => c["task_ref"] !== "WIZARD-DELAYED-CHK"),
            },
          });
          return;
        }
        if (projectReadPhase === 3 && delayedChk && concurrentChk) {
          // Second Retry lookup sees 2 concurrent matching checkpoints -> must require explicit choice.
          await route.fulfill({
            json: {
              project: data.project,
              checkpoints: [...(data.checkpoints ?? []).filter((c) => c["task_ref"] !== "WIZARD-DELAYED-CHK"), delayedChk, concurrentChk],
            },
          });
          return;
        }
      }
      await route.continue();
    });

    await wizard.getByRole("button", { name: "Back to Step 1" }).click();
    await wizard.getByLabel("Task reference").fill("WIZARD-DELAYED-CHK");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    const capBanner = page.getByTestId("handoff-capture-reconcile-banner");
    await expect(capBanner).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    // First Retry lookup returns empty -> still gated, no 2nd POST /checkpoints.
    await capBanner.getByRole("button", { name: "Retry lookup" }).click();
    await expect(capBanner).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    // Second Retry lookup returns 2 concurrent checkpoints -> explicit candidate buttons shown.
    await capBanner.getByRole("button", { name: "Retry lookup" }).click();
    const realID = String(delayedChk!["id"]);
    await expect(capBanner.getByRole("button", { name: `Use checkpoint ${realID}` })).toBeVisible();
    await expect(capBanner.getByRole("button", { name: "Use checkpoint chk_ffffffff00000002" })).toBeVisible();
    await capBanner.getByRole("button", { name: `Use checkpoint ${realID}` }).click();

    await expect(capBanner).toHaveCount(0);
    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    expect(checkpointPosts).toBe(1);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: never auto-adopts a single concurrent handoff or checkpoint without explicit selection", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    // 1. Stale baseline / clean list load + single concurrent same-input handoff must NOT auto-select.
    let interceptedProjectID = "";
    let interceptedCheckpointID = "";
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      const body = route.request().postDataJSON() as { project_id?: string; source_checkpoint_id?: string } | null;
      interceptedProjectID = body?.project_id ?? "";
      interceptedCheckpointID = body?.source_checkpoint_id ?? "";
      await route.fulfill({ status: 500, json: { error: "dropped preview" } });
    }, { times: 1 });
    await page.route("**/api/v1/handoffs", async (route) => {
      if (interceptedProjectID && route.request().method() === "GET") {
        await route.fulfill({
          json: {
            handoffs: [
              {
                id: "hof_0000000000000501",
                handoff_kind: "normal",
                created_at: new Date().toISOString(),
                project_id: interceptedProjectID,
                task_id: "task_0011223344556677",
                task_ref: "WIZARD-NO-AUTO",
                source_checkpoint_id: interceptedCheckpointID,
                scope: "personal",
                classification: "personal",
                source_agent: "codex-cli",
                target_agent: "claude-code",
                mode: "standard",
                estimated_tokens: 42,
                markdown_preview: "# Concurrent Single Handoff",
                omitted_sections: [],
                capture_warnings: [],
              },
            ],
          },
        });
        return;
      }
      await route.continue();
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-NO-AUTO");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    const banner = page.getByTestId("handoff-reconcile-banner");
    await expect(banner).toBeVisible();
    await expect(banner.getByRole("button", { name: "Inspect hof_0000000000000501" })).toBeVisible();
    await expect(page.getByTestId("handoff-preview-card")).not.toContainText("Concurrent Single Handoff");
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    await wizard.getByRole("button", { name: "Dismiss & allow new preview" }).click();
    await page.unroute("**/api/v1/handoffs");
    await page.unroute("**/api/v1/handoffs/preview");

    // 2. Single concurrent checkpoint on failed POST /checkpoints must NOT auto-pin or fire PUT /notes or POST /preview.
    let checkpointPosts = 0;
    let notesPuts = 0;
    let previewPosts = 0;
    let concurrentChk: Record<string, unknown> | null = null;
    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() === "POST") {
        checkpointPosts += 1;
        const body = route.request().postDataJSON() as { project_id: string; task_ref: string };
        const raw = execFileSync(
          m3Bin,
          ["checkpoint", "create", "--project", body.project_id, "--task", body.task_ref, "--json"],
          { env: m3Env, encoding: "utf8" },
        );
        concurrentChk = JSON.parse(raw) as Record<string, unknown>;
        await route.fulfill({ status: 500, json: { error: "dropped checkpoint create" } });
        return;
      }
      await route.continue();
    });
    await page.route("**/api/v1/checkpoints/*/notes", async (route) => {
      notesPuts += 1;
      await route.continue();
    });
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      previewPosts += 1;
      await route.continue();
    });

    await wizard.getByRole("button", { name: "Back to Step 1" }).click();
    await wizard.getByLabel("Task reference").fill("WIZARD-NO-AUTO-CHK");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Wait for explicit checkpoint choice");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    const capBanner = page.getByTestId("handoff-capture-reconcile-banner");
    const chkID = String(concurrentChk!["id"]);
    await expect(capBanner).toBeVisible();
    await expect(capBanner.getByRole("button", { name: `Use checkpoint ${chkID}` })).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    expect(notesPuts).toBe(0);
    expect(previewPosts).toBe(0);

    await capBanner.getByRole("button", { name: `Use checkpoint ${chkID}` }).click();
    await expect(capBanner).toHaveCount(0);
    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");
    expect(checkpointPosts).toBe(1);
    expect(notesPuts).toBe(1);
    expect(previewPosts).toBe(1);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: dirty Git recovery cannot clear unresolved capture and Checkpoints & Notes shares the same-task capture gate", async ({ page }) => {
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("500")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    let checkpointPosts = 0;
    let notesPuts = 0;
    let previewPosts = 0;
    let failImmediateLookup = false;
    let recoveryLiveChkID = "";

    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() === "POST") {
        checkpointPosts += 1;
        failImmediateLookup = true;
        await route.fulfill({ status: 500, json: { error: "dropped capture" } });
        return;
      }
      await route.continue();
    });
    await page.route("**/api/v1/projects/proj_*", async (route) => {
      if (failImmediateLookup) {
        failImmediateLookup = false;
        await route.fulfill({ status: 500, json: { error: "lookup unavailable" } });
        return;
      }
      await route.continue();
    });
    await page.route("**/api/v1/checkpoints/*/notes", async (route) => {
      notesPuts += 1;
      await route.continue();
    });
    await page.route("**/api/v1/handoffs/preview", async (route) => {
      previewPosts += 1;
      await route.continue();
    });
    page.on("response", async (res) => {
      if (res.url().includes("/api/v1/handoffs/recover") && res.request().method() === "POST" && res.status() === 201) {
        try {
          const body = (await res.json()) as { handoff?: { live_checkpoint_id?: string } };
          recoveryLiveChkID = body.handoff?.live_checkpoint_id ?? "";
        } catch {
          // ignore
        }
      }
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("WIZARD-CAP-GATE");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Must not auto-resume");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    const capBanner = page.getByTestId("handoff-capture-reconcile-banner");
    await expect(capBanner).toBeVisible();
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();

    // Run Dirty Git recovery for the same task: its live_checkpoint_id must NOT clear or pin the unresolved capture.
    await wizard.getByRole("button", { name: "Recover from Dirty Git State" }).click();
    await expect(wizard.getByRole("status").filter({ hasText: "Recovered handoff" })).toBeVisible();
    expect(recoveryLiveChkID).toMatch(/^chk_/);
    await wizard.getByRole("button", { name: "Adjust route & notes" }).click();
    await expect(capBanner).toBeVisible();
    await expect(capBanner.getByRole("button", { name: `Use checkpoint ${recoveryLiveChkID}` })).toHaveCount(0);
    await expect(wizard.getByRole("button", { name: /handoff preview/ })).toBeDisabled();
    expect(notesPuts).toBe(0);
    expect(previewPosts).toBe(0);

    // Switch to Checkpoints & Notes tab: same-task Create checkpoint must be gated with resolution controls visible.
    await page.getByRole("tab", { name: "Checkpoints & Notes" }).click();
    const notesTabBanner = page.getByTestId("handoff-capture-reconcile-banner");
    await expect(notesTabBanner).toBeVisible();
    await expect(page.getByRole("button", { name: "Create checkpoint", exact: true })).toBeDisabled();
    await expect(notesTabBanner.getByRole("button", { name: "Retry lookup" })).toBeVisible();
    await notesTabBanner.getByRole("button", { name: "Dismiss & allow new capture" }).click();
    await expect(page.getByRole("button", { name: "Create checkpoint", exact: true })).toBeEnabled();
    expect(checkpointPosts).toBe(1);
    expect(errors).toEqual([]);
  });

  test("Slice 5B: wizard matrix passes dark/light themes, keyboard focus, WCAG AA contrast, and initScript CSP/style checks", async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().includes("409")) errors.push(`console:${msg.text()}`);
    });
    page.on("pageerror", (err) => errors.push(`pageerror:${err.message}`));

    await page.addInitScript(() => {
      const issues: string[] = [];
      (window as unknown as { __styleIssues: string[] }).__styleIssues = issues;
      document.addEventListener("securitypolicyviolation", (event) => issues.push(event.effectiveDirective));
      new MutationObserver((records) => {
        for (const change of records) {
          if (
            change.type === "attributes" ||
            [...change.addedNodes].some(
              (node) => node instanceof Element && (node.matches("style,[style]") || node.querySelector("style,[style]")),
            )
          ) {
            issues.push("Inline style mutation");
          }
        }
      }).observe(document, { attributes: true, attributeFilter: ["style"], childList: true, subtree: true });
    });

    await page.route("**/api/v1/checkpoints/*/notes", async (route) => {
      await route.fulfill({ status: 409, json: { error: "conflict for alert contrast check" } });
    }, { times: 1 });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    await wizard.getByLabel("Task reference").fill("PROJ-99");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByLabel("Quick objective (optional)").fill("Contrast check");
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();
    await expect(page.getByTestId("handoff-notes-conflict")).toBeVisible();

    for (const theme of ["dark", "light"]) {
      if (theme === "light") await page.getByRole("button", { name: "Light theme" }).click();
      for (const vp of [{ width: 1440, height: 900 }, { width: 768, height: 900 }]) {
        await page.setViewportSize(vp);
        for (const stepName of ["1. Project & Task", "2. Route, Mode & Notes", "3. Preview & Export"]) {
          await wizard.getByRole("button", { name: stepName }).click();
          if (stepName === "1. Project & Task") {
            await wizard.getByRole("button", { name: "1. Project & Task" }).focus();
            await page.keyboard.press("Tab");
            const focusInfo = await page.evaluate(() => {
              const el = document.activeElement as HTMLElement | null;
              if (!el) return null;
              const st = getComputedStyle(el);
              return { focusVisible: el.matches(":focus-visible"), outline: st.outlineStyle, shadow: st.boxShadow };
            });
            expect(focusInfo?.focusVisible, `keyboard focus-visible (${theme} ${vp.width})`).toBe(true);
            expect(focusInfo?.outline !== "none" || focusInfo?.shadow !== "none").toBe(true);
          }

          const headings = await page.evaluate(() =>
            Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6")).map((el) => Number(el.tagName.slice(1))),
          );
          expect(headings[0]).toBe(1);
          expect(headings.filter((l) => l === 1).length).toBe(1);
          for (let i = 1; i < headings.length; i++) {
            expect(headings[i] - headings[i - 1], `heading level skip on ${stepName} (${theme} ${vp.width})`).toBeLessThanOrEqual(1);
          }

          const contrastFailures = await page.evaluate(() => {
            function parseRGBA(str: string): [number, number, number, number] {
              const ok = str.match(/oklab\(([\d.]+)\s+([-\d.]+)\s+([-\d.]+)(?:\s*\/\s*([\d.]+))?\)/);
              if (ok) {
                const L = Number(ok[1]), a = Number(ok[2]), b = Number(ok[3]);
                const alpha = ok[4] === undefined ? 1 : Number(ok[4]);
                const l_ = L + 0.3963377774 * a + 0.2158037573 * b;
                const m_ = L - 0.1055613458 * a - 0.0638541728 * b;
                const s_ = L - 0.0894841775 * a - 1.2914855480 * b;
                const l = l_ * l_ * l_, m = m_ * m_ * m_, s = s_ * s_ * s_;
                const toSRGB = (x: number) => {
                  const c = Math.max(0, Math.min(1, x));
                  return Math.round((c <= 0.0031308 ? 12.92 * c : 1.055 * Math.pow(c, 1 / 2.4) - 0.055) * 255);
                };
                return [
                  toSRGB(+4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s),
                  toSRGB(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s),
                  toSRGB(-0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s),
                  alpha,
                ];
              }
              const m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
              if (!m) return [0, 0, 0, 1];
              return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
            }
            function composite(fg: [number, number, number, number], bg: [number, number, number]): [number, number, number] {
              const a = fg[3];
              return [fg[0] * a + bg[0] * (1 - a), fg[1] * a + bg[1] * (1 - a), fg[2] * a + bg[2] * (1 - a)];
            }
            function luminance([r, g, b]: [number, number, number]): number {
              const ch = [r, g, b].map((v) => {
                const s = v / 255;
                return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
              });
              return 0.2126 * ch[0]! + 0.7152 * ch[1]! + 0.0722 * ch[2]!;
            }
            function effectiveBg(el: Element): [number, number, number] {
              const chain: Array<[number, number, number, number]> = [];
              let cur: Element | null = el;
              while (cur) {
                chain.unshift(parseRGBA(getComputedStyle(cur).backgroundColor));
                cur = cur.parentElement;
              }
              let bg: [number, number, number] = [255, 255, 255];
              for (const layer of chain) bg = composite(layer, bg);
              return bg;
            }
            const bad: string[] = [];
            const selectors = '[data-testid="handoff-wizard"] p, [data-testid="handoff-wizard"] button, [data-testid="handoff-wizard"] [role="alert"], [data-testid="handoff-preview-card"] p';
            for (const el of document.querySelectorAll(selectors)) {
              if (!(el instanceof HTMLElement) || el.offsetParent === null || !el.textContent?.trim()) continue;
              const fg = parseRGBA(getComputedStyle(el).color);
              const bg = effectiveBg(el);
              const l1 = luminance(composite(fg, bg));
              const l2 = luminance(bg);
              const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
              if (ratio < 4.5) bad.push(`${el.tagName}:${el.textContent.slice(0, 24)}=${ratio.toFixed(2)}`);
            }
            return bad;
          });
          expect(contrastFailures, `WCAG AA contrast failures on ${stepName} (${theme} ${vp.width})`).toEqual([]);

          const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
          expect(overflow, `horizontal overflow on ${stepName} (${theme} ${vp.width})`).toBe(false);
          await expect(page.locator("[style], style")).toHaveCount(0);
        }
      }
      await page.setViewportSize({ width: 1440, height: 900 });
    }
    const issues = await page.evaluate(() => (window as unknown as { __styleIssues: string[] }).__styleIssues);
    expect(issues).toEqual([]);
    expect(errors).toEqual([]);
    await context.close();
  });

  test("Slice 5B: resumes a pending capture on its original project and task after selection changes", async ({ page }) => {
    const otherRepo = path.join(tmpRoot, "other-capture-repo");
    execFileSync("git", ["clone", "--quiet", path.join(tmpRoot, "repo"), otherRepo], { env: m3Env });
    const otherProject = JSON.parse(execFileSync(
      m3Bin,
      ["project", "add", "--scope", "personal", "--name", "other-capture-project", "--path", otherRepo, "--agent", "codex-cli", "--json"],
      { env: m3Env, encoding: "utf8" },
    )) as { id: string };

    let checkpointPosts = 0;
    let capturedID = "";
    const previewPosts: unknown[] = [];
    await page.route("**/api/v1/checkpoints", async (route) => {
      if (route.request().method() !== "POST") {
        await route.continue();
        return;
      }
      checkpointPosts += 1;
      const input = route.request().postDataJSON() as { project_id: string; task_ref: string };
      const captured = JSON.parse(execFileSync(
        m3Bin,
        ["checkpoint", "create", "--project", input.project_id, "--task", input.task_ref, "--json"],
        { env: m3Env, encoding: "utf8" },
      )) as { id: string };
      capturedID = captured.id;
      await route.fulfill({ status: 500, json: { error: "dropped checkpoint response" } });
    });
    page.on("request", (request) => {
      if (request.method() === "POST" && request.url().endsWith("/api/v1/handoffs/preview")) {
        previewPosts.push(request.postDataJSON());
      }
    });

    await page.goto(`http://localhost:${m3Port}/#handoffs`, { waitUntil: "networkidle" });
    const wizard = page.getByTestId("handoff-wizard");
    const project = wizard.getByRole("combobox", { name: /^Project/ });
    const task = wizard.getByLabel("Task reference");
    await project.selectOption(otherProject.id);
    await project.selectOption({ label: "m3-demo · personal" });
    const originalProjectID = await project.inputValue();
    await task.fill("CAPTURE-TASK-A");
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Generate handoff preview" }).click();

    const banner = wizard.getByTestId("handoff-capture-reconcile-banner");
    await expect(banner).toBeVisible();
    const useCheckpoint = banner.getByRole("button", { name: `Use checkpoint ${capturedID}` });
    await expect(useCheckpoint).toBeEnabled();
    await wizard.getByRole("button", { name: "Back to Step 1" }).click();
    await task.fill("CAPTURE-TASK-B");
    await expect(useCheckpoint).toBeDisabled();
    expect(previewPosts).toHaveLength(0);

    const otherLookup = page.waitForResponse((response) =>
      response.url().endsWith(`/api/v1/projects/${otherProject.id}`));
    await project.selectOption(otherProject.id);
    expect((await otherLookup).ok()).toBe(true);
    await expect(useCheckpoint).toBeDisabled();
    const retryLookup = page.waitForRequest((request) =>
      request.method() === "GET" && request.url().includes("/api/v1/projects/proj_"));
    await banner.getByRole("button", { name: /retry lookup/i }).click();
    expect((await retryLookup).url()).toContain(`/api/v1/projects/${originalProjectID}`);
    await expect(project).toHaveValue(originalProjectID);
    await expect(task).toHaveValue("CAPTURE-TASK-A");
    await useCheckpoint.click();
    await expect(banner).toHaveCount(0);
    await wizard.getByRole("button", { name: "Continue to Step 2" }).click();
    await wizard.getByRole("button", { name: "Resume handoff preview" }).click();
    await expect(page.getByLabel("Redaction report")).toContainText("passed");

    expect(checkpointPosts).toBe(1);
    expect(previewPosts).toEqual([expect.objectContaining({
      project_id: originalProjectID,
      task_ref: "CAPTURE-TASK-A",
      source_checkpoint_id: capturedID,
    })]);
  });

  test("Slice 5C: project cards preselect workflows and Git refresh stays explicit and scoped", async ({ page }) => {
    const alternateRepo = path.join(tmpRoot, "overview-alternate-repo");
    execFileSync("git", ["clone", "--quiet", path.join(tmpRoot, "repo"), alternateRepo], { env: m3Env });
    const alternateProject = JSON.parse(execFileSync(
      m3Bin,
      ["project", "add", "--scope", "personal", "--name", "overview-alternate", "--path", alternateRepo, "--agent", "codex-cli", "--json"],
      { env: m3Env, encoding: "utf8" },
    )) as { id: string };
    let gitRequests = 0;
    let removeScopes = false;
    let releaseGit!: () => void;
    const pendingGit = new Promise<void>((resolve) => { releaseGit = resolve; });
    await page.route("**/api/v1/health", async (route) => {
      if (removeScopes) {
        await route.fulfill({ json: { status: "ok", instance_id: "scope-lost", enabled_read_scopes: [], smoke_count: 0 } });
      } else {
        await route.continue();
      }
    });
    await page.route("**/api/v1/board*", async (route) => {
      const url = new URL(route.request().url());
      if (url.searchParams.get("git") === "1") {
        gitRequests += 1;
        if (gitRequests === 2) await pendingGit;
      }
      await route.continue();
    });

    try {
      await page.goto(`http://localhost:${m3Port}/#overview`, { waitUntil: "networkidle" });
      const card = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "m3-demo" }) });
      const refreshGit = page.getByRole("button", { name: "Refresh Git status" });
      await expect(card.getByRole("progressbar", { name: "Checklist completion" })).toBeVisible();
      await expect(card.getByText(/spec documents/)).toBeVisible();
      await expect(page.getByRole("button", { name: "Run Smoke" })).toBeHidden();
      expect(gitRequests).toBe(0);
      await refreshGit.click();
      await expect(card.getByText(/changed paths?/)).toBeVisible();
      expect(gitRequests).toBe(1);

      await page.getByRole("link", { name: "Handoffs & Checkpoints" }).click();
      const wizard = page.getByTestId("handoff-wizard");
      const handoffProject = wizard.getByRole("combobox", { name: /^Project/ });
      await expect(handoffProject).not.toHaveValue("");
      const defaultProjectID = await handoffProject.inputValue();
      await page.getByRole("link", { name: "Overview" }).click();
      const chosenCard = defaultProjectID === alternateProject.id
        ? card
        : page.getByRole("article").filter({ has: page.getByRole("heading", { name: "overview-alternate" }) });

      await chosenCard.getByRole("button", { name: "Open Board" }).click();
      const projectID = await page.getByLabel("Board project").inputValue();
      expect(projectID).toMatch(/^proj_/);
      expect(projectID).not.toBe(defaultProjectID);
      await page.getByRole("link", { name: "Overview" }).click();
      await chosenCard.getByRole("button", { name: "Start Handoff" }).click();
      await expect(handoffProject).toHaveValue(projectID);
      await page.getByRole("link", { name: "Overview" }).click();
      await expect(card).toBeVisible();
      expect(gitRequests).toBe(1);

      await refreshGit.click();
      await expect.poll(() => gitRequests).toBe(2);
      removeScopes = true;
      await page.getByRole("button", { name: "Refresh Status" }).click();
      await expect(page.getByTestId("m0-unlock-hint")).toBeVisible();
      releaseGit();
      await expect(card).toHaveCount(0);
    } finally {
      releaseGit();
    }
  });

  test("Slice 5C: starter depends on the unfiltered checklist response and metadata stays inert", async ({ page }) => {
    let includeEmptyProject = true;
    await page.route("**/api/v1/board*", async (route) => {
      const checklist = {
        rel_path: "TODO.md", status: "ok", open_count: 1, done_count: 0, total_count: 1, truncated: false,
        items: [{ line: 2, done: false, text: "An open item" }],
      };
      const fixture = (id: string, name: string, overrides: Record<string, unknown>) => ({
        project_id: "proj_abcdefabcdefabc" + id,
        name,
        scope: "personal",
        default_classification: "personal",
        allowed_agents: ["codex-cli"],
        registration_revision: 1,
        repo_accessible: true,
        tracked_tasks: [],
        checklist_docs: [checklist],
        ...overrides,
      });
      await route.fulfill({ json: {
        scopes: ["personal"],
        summary: { project_count: 5, tracked_task_count: 0, checklist_open: 1, checklist_done: 0 },
        projects: [
        fixture("a", "Empty repo", {
          checklist_docs: [],
          spec_docs: [{ rel_path: "docs/spec.md", title: "<script>inert spec</script>", status_hint: "Draft" }],
          spec_docs_incomplete: true,
          git_summary: { status: "incomplete" },
        }),
        fixture("b", "Existing checklist", {}),
        fixture("c", "Rebound repo", { repo_accessible: false, repo_warning: "project_rebound", checklist_docs: [] }),
        fixture("d", "Missing checklist metadata", { checklist_docs: undefined }),
        fixture("e", "Skipped checklist", {
          checklist_docs: [{ ...checklist, status: "skipped", items: [], reason: "symlink" }],
        }),
      ].filter((item) => includeEmptyProject || item.name !== "Empty repo") } });
    });
    await page.goto(`http://localhost:${m3Port}/#board`);
    const board = page.getByTestId("task-board-card");
    const empty = board.getByTestId("board-project-proj_abcdefabcdefabca");
    await expect(empty.getByRole("button", { name: "Copy TODO.md starter" })).toBeVisible();
    await expect(empty.getByText("<script>inert spec</script>")).toBeVisible();
    await expect(empty.getByText("Spec document discovery incomplete")).toBeVisible();
    await expect(empty.getByText("Git scan incomplete")).toBeVisible();
    await expect(empty.getByText(/changed paths?/)).toHaveCount(0);
    await expect(board.getByText("Repository registration changed. Refresh the board.")).toBeVisible();
    await expect(board.getByText("Checklist availability could not be verified.")).toBeVisible();
    await expect(board.getByText("skipped: symlink")).toBeVisible();
    await board.getByRole("button", { name: "Done", exact: true }).click();
    const existing = board.getByTestId("board-project-proj_abcdefabcdefabcb");
    await expect(existing.getByText("Some checklist items are hidden by the current filters.")).toBeVisible();
    await expect(board.getByRole("button", { name: "Copy TODO.md starter" })).toHaveCount(1);
    await expect(page.locator("[style], style")).toHaveCount(0);
    const projectFilter = board.getByLabel("Board project");
    await projectFilter.selectOption({ label: "Empty repo" });
    includeEmptyProject = false;
    await board.getByRole("button", { name: "Refresh Board" }).click();
    await expect(board.getByText("Selected project unavailable.")).toBeVisible();
    await board.getByRole("button", { name: "Show all projects" }).click();
    await expect(projectFilter).toHaveValue("");
    await expect(existing).toBeVisible();
  });

  test("Slice 5D: config links and restore previews stay bound to an eligible file", async ({ page }) => {
    const activeRoot = {
      id: "cfg_abcdefabcdefabca", tool: "kiro-cli", surface: "wsl_cli", scope: "personal",
      logical_path: "/fixture/active-config", optional: false,
    };
    const brokenRoot = { ...activeRoot, id: "cfg_abcdefabcdefabcb", logical_path: "/fixture/broken-config" };
    const missingRootID = "cfg_abcdefabcdefabcc";
    const ownership = {
      resolution_status: "valid", fs_kind: "regular_file", git_provenance: "untracked",
      config_provenance: "native", drift_status: "expected", write_policy: "eligible_for_restore",
      ui_badge: "native-standalone",
    };
    const eligible = {
      file_id: "agents/allowed.md", size_bytes: 12, fs_type: "ext4", browse_allowed: true,
      snapshot_allowed: true, ownership,
    };
    const excluded = { ...eligible, file_id: "agents/excluded.md", snapshot_allowed: false };
    const windowsFile = { ...eligible, file_id: "agents/windows.md", fs_type: "9p" };
    let releasePreview!: () => void;
    const pendingPreview = new Promise<void>((resolve) => { releasePreview = resolve; });
    let inspectedRoots = 0;
    let restorePosts = 0;

    await page.route("**/api/v1/search?*", (route) => route.fulfill({ json: {
      hits: [{ kind: "config", scope: "personal", id: missingRootID, title: "Stale config link", match_type: "title" }],
      scopes: ["personal"], total_matches: 1, truncated: false,
    } }));
    await page.route("**/api/v1/config-roots**", async (route) => {
      const url = new URL(route.request().url());
      const [, , , , id, endpoint] = url.pathname.split("/");
      const root = id === brokenRoot.id ? brokenRoot : activeRoot;
      const file = [eligible, excluded, windowsFile].find((entry) => entry.file_id === url.searchParams.get("file_id"));

      if (url.pathname.endsWith("/config-roots")) {
        await route.fulfill({ json: { config_roots: [activeRoot, brokenRoot] } });
      } else if (endpoint === "diff" && file) {
        await route.fulfill({ json: { ...file, root_id: id, has_diff: false, diff: "" } });
      } else if (endpoint === "files" && file) {
        await route.fulfill({ json: { file: { ...file, root_id: id, content: "Fixture rule" } } });
      } else if (endpoint === "files") {
        inspectedRoots += 1;
        const broken = root.id === brokenRoot.id;
        await route.fulfill({ json: {
          root,
          fs_type: broken ? "unknown" : "ext4",
          root_ownership: broken ? { ...ownership, resolution_status: "dangling", drift_status: "detached", ui_badge: "drifted" } : ownership,
          files: broken ? [] : [eligible, excluded, windowsFile],
          warnings: [], files_total: broken ? 0 : 3, files_truncated: false,
        } });
      } else if (endpoint === "snapshots") {
        await route.fulfill({ json: { snapshots: [] } });
      } else if (endpoint === "restore-preview") {
        restorePosts += 1;
        await pendingPreview;
        await route.fulfill({ json: {
          restore_preview: {
            preview_id: "rst_abcdefabcdefabcd", root_id: id, source_store: "native_repo_git",
            registration_revision: 1, snapshot_commit_sha: "abcdef012345", has_diff: false,
          },
        } });
      } else {
        await route.continue();
      }
    });

    try {
      await page.goto(`http://localhost:${m3Port}/#search`);
      const search = page.getByTestId("search-card");
      await search.getByLabel("Search Workbench").fill("stale");
      await search.getByRole("button", { name: "Search", exact: true }).click();
      await search.getByRole("button", { name: "Stale config link" }).click();

      const root = page.getByLabel("Config Root");
      const files = page.getByTestId("config-studio-files");
      const restoreTab = page.getByRole("tab", { name: "Restore preview" });
      await expect(page.getByTestId("config-studio-error")).toHaveText("The linked config root is unavailable.");
      await expect(root).toHaveValue("");
      await expect(files).toHaveCount(0);
      expect(inspectedRoots).toBe(0);

      await root.selectOption(activeRoot.id);
      await expect(root.locator("option:checked")).toHaveText("kiro-cli · WSL CLI · /fixture/active-config");
      await expect(files.getByText("Standalone config").first()).toBeVisible();
      for (const file of [excluded, windowsFile]) {
        await files.locator(":scope > div").filter({ hasText: file.file_id }).getByRole("button", { name: "Inspect" }).click();
        await expect(page.getByTestId("config-file-content")).toBeVisible();
        await expect(restoreTab).toBeDisabled();
      }

      const inspectEligible = files.locator(":scope > div").filter({ hasText: eligible.file_id }).getByRole("button", { name: "Inspect" });
      await inspectEligible.click();
      await restoreTab.click();
      await page.getByLabel("Restore source store").selectOption("native_repo_git");
      await page.getByLabel("Commit SHA").fill("");
      await expect(page.getByRole("button", { name: "Preview Restore" })).toBeEnabled();
      const request = page.waitForRequest((request) => request.url().endsWith("/restore-preview"));
      await page.getByRole("button", { name: "Preview Restore" }).click();
      expect((await request).postDataJSON()).toMatchObject({ file_id: eligible.file_id, commit_sha: "" });
      await root.selectOption(brokenRoot.id);
      await expect(page.getByText(`agw config remove --id ${brokenRoot.id}`, { exact: true })).toBeVisible();
      await root.selectOption(activeRoot.id);
      await inspectEligible.click();
      await restoreTab.click();
      const response = page.waitForResponse((response) => response.url().endsWith("/restore-preview"));
      releasePreview();
      expect((await response).ok()).toBe(true);
      await expect(page.getByTestId("config-restore-preview-result")).toHaveCount(0);
      expect(restorePosts).toBe(1);
    } finally {
      releasePreview();
    }
  });

  test("Slice 5D: usage hides stale windows and explains zero parsed events", async ({ page }) => {
    let releaseStats!: () => void;
    const pendingStats = new Promise<void>((resolve) => { releaseStats = resolve; });
    await page.route("**/api/v1/stats?*", async (route) => {
      if (new URL(route.request().url()).searchParams.get("days") !== "7") {
        await route.continue();
        return;
      }
      await pendingStats;
      const emptyRoot = {
        root_id: "usage_empty", scope: "personal", tool: "generic-jsonl", label: "Demo logs",
        disabled: false, accessible: true, files_scanned: 0, files_skipped: 0, malformed_lines: 0,
        requests: 0, truncated: false,
      };
      await route.fulfill({ json: {
        days: 7, scopes: ["personal"], by_day: [], by_tool: [],
        summary: {
          root_count: 3, active_root_count: 2, sessions: 0, requests: 0, input_tokens: 0,
          output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0,
        },
        roots: [
          emptyRoot,
          { ...emptyRoot, root_id: "usage_disabled", label: "Old logs", disabled: true },
          { ...emptyRoot, root_id: "usage_unreadable", label: "Unavailable logs", accessible: false },
        ],
      } });
    });
    try {
      await page.goto(`http://localhost:${m3Port}/#usage`);
      const stats = page.getByTestId("usage-stats-card");
      await expect(stats.getByRole("img", { name: "Tokens by tool chart" })).toBeVisible();
      await expect(stats.getByText("Combined tokens", { exact: true }).first()).toBeVisible();
      const request = page.waitForRequest((request) => request.url().includes("/stats?days=7"));
      await stats.getByRole("button", { name: "7d", exact: true }).click();
      await request;
      await expect(stats.getByRole("img", { name: / chart$/ })).toHaveCount(0);
      await expect(stats.getByText("321", { exact: true })).toHaveCount(0);
      releaseStats();
      await expect(stats.getByText("No usage events were parsed in the last 7 days.")).toBeVisible();
      await expect(stats.getByText("Demo logs")).toBeVisible();
      await expect(stats.getByText("No matching log files")).toBeVisible();
      await expect(stats.getByText("Old logs")).toBeVisible();
      await expect(stats.getByText("Disabled", { exact: true })).toBeVisible();
      await expect(stats.getByText("Log root is inaccessible")).toBeVisible();
    } finally {
      releaseStats();
    }
  });

});
