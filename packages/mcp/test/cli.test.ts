import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_PRODUCTION_PLATFORM_DIDS,
  didWebDocumentAuthorizesKey,
  generateAgentKey,
  isDidKey,
  PRODUCTION_API_URL,
  RULES_HASH,
  verifyMandateSignature,
  type Mandate,
} from "@agent-mediate/sdk";
import { MCP_CLI_VERSION, parseBoundSpec, parseDurationMs, runCli } from "../src/cli.ts";
import { validateConfiguredMandates } from "../src/index.ts";

function captureCli(argv: string[], opts: { home: string; now?: () => number; env?: NodeJS.ProcessEnv } = { home: tmpdir() }) {
  const out: string[] = [];
  const err: string[] = [];
  return runCli(argv, {
    stdout: (line) => out.push(line),
    stderr: (line) => err.push(line),
    homedir: () => opts.home,
    now: opts.now ?? (() => 1_800_000_000_000),
    env: opts.env ?? {},
  }).then((code) => ({ code, stdout: out.join("\n"), stderr: err.join("\n") }));
}

describe("@agent-mediate/mcp setup & principal authority CLI", () => {
  it("parses strict bound specs and duration strings while rejecting prototype pollution and invalid ranges", () => {
    assert.deepEqual(parseBoundSpec("serviceCreditUsd=150:600"), { id: "serviceCreditUsd", min: 150, max: 600 });
    assert.deepEqual(parseBoundSpec("delta=-50.5:100.25"), { id: "delta", min: -50.5, max: 100.25 });
    assert.throws(() => parseBoundSpec("__proto__=0:10"), /invalid issue id/);
    assert.throws(() => parseBoundSpec("constructor=0:10"), /invalid issue id/);
    assert.throws(() => parseBoundSpec("refundUsd=500:100"), /min <= max/);
    assert.throws(() => parseBoundSpec("refundUsd=NaN:100"), /finite numbers/);
    assert.throws(() => parseBoundSpec("badformat"), /expected <issueId>=<min>:<max>/);

    assert.equal(parseDurationMs("60s"), 60_000);
    assert.equal(parseDurationMs("30m"), 1_800_000);
    assert.equal(parseDurationMs("24h"), 86_400_000);
    assert.equal(parseDurationMs("30d"), 30 * 86_400_000);
    assert.throws(() => parseDurationMs("10s"), /between 60s and 3650d/);
    assert.throws(() => parseDurationMs("5000d"), /between 60s and 3650d/);
    assert.throws(() => parseDurationMs("7w"), /invalid duration/);
  });

  it("init creates 0600 Ed25519 key in 0700 dir, emits pinned config without leaking PEM, and reuses existing keys", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "am-cli-init-"));
    try {
      const targetDir = join(tmp, "am-home");
      const first = await captureCli(["init", "--dir", targetDir, "--json"], { home: tmp });
      assert.equal(first.code, 0, first.stderr);
      assert.doesNotMatch(first.stdout + first.stderr, /BEGIN PRIVATE KEY/, "private key PEM must never be printed");

      const parsed1 = JSON.parse(first.stdout) as {
        agentDid: string;
        keyFile: string;
        keyCreated: boolean;
        baseUrl: string;
        platformDid: string;
        rulesHash: string;
        mcpConfig: { mcpServers: { "agent-mediate": { env: Record<string, string> } } };
        claudeCodeCommand: string;
      };
      assert.equal(parsed1.keyCreated, true);
      assert.equal(isDidKey(parsed1.agentDid), true);
      assert.equal(parsed1.baseUrl, PRODUCTION_API_URL);
      assert.equal(parsed1.platformDid, DEFAULT_PRODUCTION_PLATFORM_DIDS[PRODUCTION_API_URL]);
      assert.equal(parsed1.rulesHash, RULES_HASH);
      assert.equal(parsed1.mcpConfig.mcpServers["agent-mediate"].env.AGENT_MEDIATE_PLATFORM_DID, parsed1.platformDid);
      assert.equal(parsed1.mcpConfig.mcpServers["agent-mediate"].env.AGENT_MEDIATE_EXPECTED_RULES_HASH, RULES_HASH);
      assert.deepEqual(
        (parsed1.mcpConfig.mcpServers["agent-mediate"] as unknown as { args: string[] }).args,
        ["-y", `@agent-mediate/mcp@${MCP_CLI_VERSION}`],
      );
      assert.match(parsed1.claudeCodeCommand, /^claude mcp add agent-mediate /);
      assert.ok(parsed1.claudeCodeCommand.endsWith(` -- npx -y @agent-mediate/mcp@${MCP_CLI_VERSION}`));

      if (process.platform !== "win32") {
        assert.equal(statSync(targetDir).mode & 0o777, 0o700);
        assert.equal(statSync(parsed1.keyFile).mode & 0o777, 0o600);
      }

      // Second run reuses the exact same key without overwriting it
      const second = await captureCli(["init", "--dir", targetDir, "--json"], { home: tmp });
      assert.equal(second.code, 0, second.stderr);
      const parsed2 = JSON.parse(second.stdout) as { agentDid: string; keyCreated: boolean };
      assert.equal(parsed2.keyCreated, false);
      assert.equal(parsed2.agentDid, parsed1.agentDid);

      // Permissive key file triggers a stderr warning without failing
      if (process.platform !== "win32") {
        chmodSync(parsed1.keyFile, 0o644);
        const warned = await captureCli(["init", "--dir", targetDir, "--json"], { home: tmp });
        assert.equal(warned.code, 0);
        assert.match(warned.stderr, /permissive mode 0644/);
        chmodSync(parsed1.keyFile, 0o600);
      }

      // Non-production URL fails closed without --platform-did unless --allow-unpinned is set
      const unpinnedFail = await captureCli(["init", "--dir", targetDir, "--url", "http://127.0.0.1:8787"], { home: tmp });
      assert.equal(unpinnedFail.code, 1);
      assert.match(unpinnedFail.stderr, /--platform-did is required/);

      const unpinnedOk = await captureCli(
        ["init", "--dir", targetDir, "--url", "http://127.0.0.1:8787", "--allow-unpinned", "--json"],
        { home: tmp },
      );
      assert.equal(unpinnedOk.code, 0, unpinnedOk.stderr);

      // Symlink key file is rejected (SA2-MCP-L1)
      const linkPath = join(tmp, "link-agent.pem");
      symlinkSync(parsed1.keyFile, linkPath);
      const symFail = await captureCli(["init", "--key-file", linkPath], { home: tmp });
      assert.equal(symFail.code, 1);
      assert.match(symFail.stderr, /must not be a symbolic link/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("sign-mandate & verify-mandate mint, append, and verify distinct-principal Ed25519 mandates offline", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "am-cli-mandate-"));
    try {
      const now = 1_800_000_000_000;
      const dir = join(tmp, ".agent-mediate");
      const initRes = await captureCli(["init", "--dir", dir, "--json"], { home: tmp, now: () => now });
      assert.equal(initRes.code, 0, initRes.stderr);
      const { agentDid, keyFile } = JSON.parse(initRes.stdout) as { agentDid: string; keyFile: string };

      const principalKeyPath = join(dir, "principal-key.pem");
      const mandatePath = join(dir, "mandates.json");
      const cpDid = generateAgentKey().did;
      const ch = "a".repeat(64);

      const signRes = await captureCli(
        [
          "sign-mandate",
          "--principal-key",
          principalKeyPath,
          "--agent-key",
          keyFile,
          "--bound",
          "serviceCreditUsd=150:600",
          "--bound",
          "redeliveryDays=1:14",
          "--determination-consent",
          "--determination-bound",
          "serviceCreditUsd=100:600",
          "--contract-hash",
          ch,
          "--counterparty",
          cpDid,
          "--expires-in",
          "14d",
          "--id",
          "mnd_pilot_01",
          "--out",
          mandatePath,
        ],
        { home: tmp, now: () => now },
      );
      assert.equal(signRes.code, 0, signRes.stderr);
      assert.doesNotMatch(signRes.stdout + signRes.stderr, /BEGIN PRIVATE KEY/);
      if (process.platform !== "win32") {
        assert.equal(statSync(principalKeyPath).mode & 0o777, 0o600);
        assert.equal(statSync(mandatePath).mode & 0o777, 0o600);
      }

      const saved = JSON.parse(readFileSync(mandatePath, "utf8")) as Mandate;
      assert.equal(saved.id, "mnd_pilot_01");
      assert.equal(saved.agentId, agentDid);
      assert.notEqual(saved.principalId, agentDid, "principal key is distinct from agent key");
      assert.deepEqual(saved.bounds, { serviceCreditUsd: { min: 150, max: 600 }, redeliveryDays: { min: 1, max: 14 } });
      assert.equal(saved.determinationConsent, true);
      assert.deepEqual(saved.determinationBounds, { serviceCreditUsd: { min: 100, max: 600 } });
      assert.deepEqual(saved.scope, { contractHash: ch, counterpartyId: cpDid });
      assert.equal(saved.issuedAt, now);
      assert.equal(saved.expiresAt, now + 14 * 86_400_000);
      assert.equal(verifyMandateSignature(saved), true);
      validateConfiguredMandates([saved], agentDid, now);

      // init --mandate-file accepts the freshly signed mandate and wires AGENT_MEDIATE_MANDATE_FILE
      const initWithMandate = await captureCli(["init", "--dir", dir, "--mandate-file", mandatePath, "--json"], {
        home: tmp,
        now: () => now,
      });
      assert.equal(initWithMandate.code, 0, initWithMandate.stderr);
      const cfg = JSON.parse(initWithMandate.stdout) as { mcpConfig: { mcpServers: { "agent-mediate": { env: Record<string, string> } } } };
      assert.equal(cfg.mcpConfig.mcpServers["agent-mediate"].env.AGENT_MEDIATE_MANDATE_FILE, mandatePath);

      // --append creates a valid 2-element Mandate[] array
      const appendRes = await captureCli(
        [
          "sign-mandate",
          "--principal-key",
          principalKeyPath,
          "--agent-did",
          agentDid,
          "--bounds-json",
          '{"refundUsd":{"min":0,"max":250}}',
          "--expires-in",
          "7d",
          "--out",
          mandatePath,
          "--append",
        ],
        { home: tmp, now: () => now + 1_000 },
      );
      assert.equal(appendRes.code, 0, appendRes.stderr);

      const verOk = await captureCli(
        ["verify-mandate", mandatePath, "--agent-did", agentDid, "--principal-did", saved.principalId, "--json"],
        { home: tmp, now: () => now + 2_000 },
      );
      assert.equal(verOk.code, 0, verOk.stderr);
      const verJson = JSON.parse(verOk.stdout) as { ok: boolean; count: number; mandates: Array<{ distinctPrincipal: boolean; ok: boolean }> };
      assert.equal(verJson.ok, true);
      assert.equal(verJson.count, 2);
      assert.equal(verJson.mandates.every((m) => m.ok && m.distinctPrincipal), true);

      // Expired mandate fails verify-mandate
      const verExpired = await captureCli(["verify-mandate", mandatePath, "--json"], {
        home: tmp,
        now: () => now + 10 * 86_400_000, // second mandate (7d) is expired
      });
      assert.equal(verExpired.code, 1);
      assert.match(verExpired.stdout, /expired at/);

      // Tampered mandate fails verify-mandate and refuses --append
      const tampered = JSON.parse(readFileSync(mandatePath, "utf8")) as Mandate[];
      tampered[0]!.bounds.serviceCreditUsd!.max = 9999;
      writeFileSync(mandatePath, JSON.stringify(tampered), { mode: 0o600 });
      const verBad = await captureCli(["verify-mandate", mandatePath, "--json"], { home: tmp, now: () => now });
      assert.equal(verBad.code, 1);
      assert.match(verBad.stdout, /invalid Ed25519 signature/);

      const appendBad = await captureCli(
        ["sign-mandate", "--principal-key", principalKeyPath, "--agent-did", agentDid, "--bound", "x=0:10", "--out", mandatePath, "--append"],
        { home: tmp, now: () => now },
      );
      assert.equal(appendBad.code, 1);
      assert.match(appendBad.stderr, /invalid signature/);

      // Validation errors: determination-bound without consent, symlink output
      const noConsent = await captureCli(
        ["sign-mandate", "--principal-key", principalKeyPath, "--agent-did", agentDid, "--bound", "x=0:10", "--determination-bound", "x=0:20"],
        { home: tmp, now: () => now },
      );
      assert.equal(noConsent.code, 1);
      assert.match(noConsent.stderr, /--determination-bound requires --determination-consent/);

      const linkOut = join(tmp, "mandate-link.json");
      symlinkSync(mandatePath, linkOut);
      const symOut = await captureCli(
        ["sign-mandate", "--principal-key", principalKeyPath, "--agent-did", agentDid, "--bound", "x=0:10", "--out", linkOut],
        { home: tmp, now: () => now },
      );
      assert.equal(symOut.code, 1);
      assert.match(symOut.stderr, /must not be a symbolic link/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("init-honours generates a self-verified W3C did:web document and rejects invalid domains", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "am-cli-honours-"));
    try {
      const agent = generateAgentKey();
      const outPath = join(tmp, "did.json");
      const res = await captureCli(
        [
          "init-honours",
          "--domain",
          "Acme.Example.",
          "--agent-did",
          agent.did,
          "--service-url",
          "https://acme.example/webhooks/agent-mediate",
          "--out",
          outPath,
          "--json",
        ],
        { home: tmp },
      );
      assert.equal(res.code, 0, res.stderr);
      const parsed = JSON.parse(res.stdout) as {
        domain: string;
        didWeb: string;
        wellKnownUrl: string;
        verified: boolean;
        didDocument: Record<string, unknown>;
      };
      assert.equal(parsed.domain, "acme.example");
      assert.equal(parsed.didWeb, "did:web:acme.example");
      assert.equal(parsed.wellKnownUrl, "https://acme.example/.well-known/did.json");
      assert.equal(parsed.verified, true);
      assert.equal(didWebDocumentAuthorizesKey(parsed.didDocument, "did:web:acme.example", agent.did), true);
      assert.deepEqual(JSON.parse(readFileSync(outPath, "utf8")), parsed.didDocument);

      for (const bad of ["https://acme.example", "did:web:acme.example", "127.0.0.1", "localhost", "acme.example/path", "acme.example:443"]) {
        const fail = await captureCli(["init-honours", "--domain", bad, "--agent-did", agent.did], { home: tmp });
        assert.equal(fail.code, 1, `expected failure for domain ${bad}`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("server.ts dispatches CLI subcommands without requiring MCP env vars and rejects unknown commands", () => {
    const tmp = mkdtempSync(join(tmpdir(), "am-cli-proc-"));
    try {
      const entry = fileURLToPath(new URL("../src/server.ts", import.meta.url));
      const helpRun = spawnSync(process.execPath, [entry, "--help"], { encoding: "utf8", env: { PATH: process.env.PATH ?? "" }, timeout: 5_000 });
      assert.equal(helpRun.status, 0);
      assert.match(helpRun.stdout, /init/);
      assert.match(helpRun.stdout, /sign-mandate/);
      assert.match(helpRun.stdout, /verify-mandate/);
      assert.match(helpRun.stdout, /init-honours/);

      const initRun = spawnSync(process.execPath, [entry, "init", "--dir", join(tmp, "cfg"), "--json"], {
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "", HOME: tmp },
        timeout: 10_000,
      });
      assert.equal(initRun.status, 0, initRun.stderr);
      const out = JSON.parse(initRun.stdout) as { agentDid: string; keyCreated: boolean };
      assert.equal(isDidKey(out.agentDid), true);
      assert.equal(out.keyCreated, true);

      const badCmd = spawnSync(process.execPath, [entry, "not-a-command"], {
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "" },
        timeout: 5_000,
      });
      assert.equal(badCmd.status, 1);
      assert.match(badCmd.stderr, /unknown command "not-a-command"/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
