/**
 * Operator & developer setup CLI for `@agent-mediate/mcp`.
 *
 * Subcommands (invoked via `npx -y @agent-mediate/mcp <subcommand>`):
 *   - `init`            Generate/verify local 0600 Ed25519 key, emit pinned MCP config, optional `$0.00` Practice Bot smoke check
 *   - `sign-mandate`    Sign a principal-authorized `agent-mediate/mandate/v1` JSON file offline (for `AGENT_MEDIATE_MANDATE_FILE`)
 *   - `verify-mandate`  Verify Ed25519 signatures, expiry, and principal/agent bindings on a Mandate JSON file offline
 *   - `init-honours`    Generate & verify a W3C `did:web` (`/.well-known/did.json`) document for Settlement Honours Roll opt-in
 *
 * Security invariants:
 *   - Never prints private key PEM bytes to stdout or stderr.
 *   - Refuses symbolic links on key files, mandate files, output files, and their parent directories (`SA2-MCP-L1`).
 *   - Creates keys atomically with `O_CREAT | O_EXCL` (`flag: "wx"`) and mode `0600` inside `0700` parent directories (`CR-SDK-L8`).
 *   - Rejects prototype-polluting keys (`__proto__`, `constructor`, `prototype`) and non-finite/inverted bounds (`SEC-3`).
 */
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { homedir as osHomedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import {
  AgentMediateClient,
  agentKeyFromPem,
  buildDidWebDocument,
  contractHash,
  DEFAULT_PRODUCTION_PLATFORM_DIDS,
  didWebDocumentAuthorizesKey,
  didWebFromUrl,
  generateAgentKey,
  isDidKey,
  normalizeBaseUrl,
  PRODUCTION_API_URL,
  RULES_HASH,
  RULES_VERSION,
  signMandate,
  urlFromDidWeb,
  verifyMandateSignature,
  type AgentKey,
  type DidWebService,
  type Mandate,
} from "@agent-mediate/sdk";
import { validateConfiguredMandates, validateMaxBoundsCeiling } from "./index.ts";

export const MCP_CLI_VERSION = "0.2.3";
export const CLI_SUBCOMMANDS: ReadonlySet<string> = new Set([
  "init",
  "sign-mandate",
  "verify-mandate",
  "init-honours",
  "help",
]);

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);
const DURATION_RE = /^(\d+(?:\.\d+)?)(s|m|h|d)$/i;
const MIN_DURATION_MS = 60_000;
const MAX_DURATION_MS = 3_650 * 86_400_000;
const DEFAULT_MANDATE_TTL_MS = 30 * 86_400_000;

export interface CliIo {
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
  homedir?: () => string;
  fetchImpl?: typeof fetch;
}

export function expandHomePath(raw: string, homeDir: string = osHomedir()): string {
  if (raw === "~") return homeDir;
  if (raw.startsWith("~/") || raw.startsWith("~\\")) return join(homeDir, raw.slice(2));
  return raw;
}

function ensureSafeParentDir(filePath: string, label: string): void {
  const parentDir = dirname(filePath);
  if (!parentDir || parentDir === ".") return;
  if (existsSync(parentDir)) {
    const st = lstatSync(parentDir);
    if (st.isSymbolicLink()) {
      throw new Error(`${label} parent directory (${parentDir}) must not be a symbolic link`);
    }
    if (!st.isDirectory()) {
      throw new Error(`${label} parent path (${parentDir}) is not a directory`);
    }
    return;
  }
  mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  chmodSync(parentDir, 0o700);
}

export function readFileSafeNoSymlink(filePath: string, label: string): string {
  if (!existsSync(filePath)) {
    throw new Error(`${label} (${filePath}) does not exist`);
  }
  const st = lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`${label} (${filePath}) must not be a symbolic link`);
  }
  if (!st.isFile()) {
    throw new Error(`${label} (${filePath}) must be a regular file`);
  }
  return readFileSync(filePath, "utf8");
}

export function writeFileAtomicNoSymlink(filePath: string, content: string, mode: number, label: string): void {
  ensureSafeParentDir(filePath, label);
  if (existsSync(filePath)) {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink()) {
      throw new Error(`${label} (${filePath}) must not be a symbolic link`);
    }
    if (!st.isFile()) {
      throw new Error(`${label} (${filePath}) must be a regular file`);
    }
  }
  const tmpPath = `${filePath}.tmp-${randomBytes(6).toString("hex")}`;
  try {
    writeFileSync(tmpPath, content, { mode, flag: "wx" });
    chmodSync(tmpPath, mode);
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

export function ensureKeyFile(
  filePath: string,
  opts: { create: boolean; label: string; warn?: (msg: string) => void },
): { key: AgentKey; created: boolean; path: string } {
  const absPath = resolve(filePath);
  ensureSafeParentDir(absPath, opts.label);
  let created = false;
  if (opts.create) {
    const generated = generateAgentKey();
    try {
      writeFileSync(absPath, generated.privateKey.export({ type: "pkcs8", format: "pem" }) as string, {
        mode: 0o600,
        flag: "wx",
      });
      chmodSync(absPath, 0o600);
      created = true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
  }
  const pem = readFileSafeNoSymlink(absPath, opts.label);
  if (!created && process.platform !== "win32") {
    const mode = statSync(absPath).mode & 0o777;
    if ((mode & 0o077) !== 0) {
      opts.warn?.(`warning: ${absPath} has permissive mode 0${mode.toString(8)} (expected 0600)`);
    }
  }
  return { key: agentKeyFromPem(pem), created, path: absPath };
}

export function parseBoundSpec(raw: string): { id: string; min: number; max: number } {
  const m = /^([^=\s]+)=([^:\s]+):([^:\s]+)$/.exec(raw.trim());
  if (!m) {
    throw new Error(`invalid bound "${raw}": expected <issueId>=<min>:<max> (e.g. serviceCreditUsd=150:600)`);
  }
  const id = m[1]!;
  if (!id || FORBIDDEN_KEYS.has(id) || id.length > 64) {
    throw new Error(`invalid issue id "${id}" in bound "${raw}"`);
  }
  const min = Number(m[2]);
  const max = Number(m[3]);
  if (!Number.isFinite(min) || !Number.isFinite(max) || min > max) {
    throw new Error(`invalid range in bound "${raw}": min and max must be finite numbers with min <= max`);
  }
  return { id, min, max };
}

export function parseBoundsFromFlags(
  boundSpecs: string[] | undefined,
  boundsJson: string | undefined,
  flagName = "--bound",
): Record<string, { min: number; max: number }> {
  if (boundSpecs && boundSpecs.length > 0 && boundsJson !== undefined) {
    throw new Error(`pass either ${flagName} or --bounds-json, not both`);
  }
  if (boundsJson !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(boundsJson);
    } catch {
      throw new Error("--bounds-json must be valid JSON");
    }
    return validateMaxBoundsCeiling(parsed);
  }
  if (!boundSpecs || boundSpecs.length === 0) {
    throw new Error(`at least one ${flagName} <issueId>=<min>:<max> (or --bounds-json) is required`);
  }
  const out: Record<string, { min: number; max: number }> = {};
  for (const spec of boundSpecs) {
    const { id, min, max } = parseBoundSpec(spec);
    if (Object.prototype.hasOwnProperty.call(out, id)) {
      throw new Error(`duplicate issue id "${id}" in ${flagName}`);
    }
    out[id] = { min, max };
  }
  return out;
}

export function parseDurationMs(raw: string): number {
  const m = DURATION_RE.exec(raw.trim());
  if (!m) {
    throw new Error(`invalid duration "${raw}": expected <number><s|m|h|d> (e.g. 24h, 30d)`);
  }
  const qty = Number(m[1]);
  const unit = m[2]!.toLowerCase();
  const mult = unit === "s" ? 1_000 : unit === "m" ? 60_000 : unit === "h" ? 3_600_000 : 86_400_000;
  const ms = Math.round(qty * mult);
  if (!Number.isSafeInteger(ms) || ms < MIN_DURATION_MS || ms > MAX_DURATION_MS) {
    throw new Error(`duration "${raw}" must be between 60s and 3650d`);
  }
  return ms;
}

function parseExpiresAt(expiresIn: string | undefined, expiresAtRaw: string | undefined, now: number): number {
  if (expiresIn !== undefined && expiresAtRaw !== undefined) {
    throw new Error("pass either --expires-in or --expires-at, not both");
  }
  if (expiresAtRaw !== undefined) {
    const trimmed = expiresAtRaw.trim();
    const parsed = /^\d+$/.test(trimmed) ? Number(trimmed) : Date.parse(trimmed);
    if (!Number.isSafeInteger(parsed) || parsed <= now) {
      throw new Error("--expires-at must be a future Unix ms timestamp or ISO-8601 date");
    }
    return parsed;
  }
  const ttlMs = expiresIn !== undefined ? parseDurationMs(expiresIn) : DEFAULT_MANDATE_TTL_MS;
  return now + ttlMs;
}

export function buildMcpConfigSnippet(opts: {
  baseUrl: string;
  keyFile: string;
  platformDid?: string;
  expectedRulesHash?: string;
  mandateFile?: string;
  maxBoundsFile?: string;
}): Record<string, unknown> {
  const env: Record<string, string> = {
    AGENT_MEDIATE_URL: opts.baseUrl,
    AGENT_MEDIATE_AGENT_KEY_FILE: opts.keyFile,
    ...(opts.platformDid ? { AGENT_MEDIATE_PLATFORM_DID: opts.platformDid } : {}),
    ...(opts.expectedRulesHash ? { AGENT_MEDIATE_EXPECTED_RULES_HASH: opts.expectedRulesHash } : {}),
    ...(opts.mandateFile ? { AGENT_MEDIATE_MANDATE_FILE: opts.mandateFile } : {}),
    ...(opts.maxBoundsFile ? { AGENT_MEDIATE_MAX_BOUNDS_FILE: opts.maxBoundsFile } : {}),
  };
  return {
    mcpServers: {
      "agent-mediate": {
        command: "npx",
        args: ["-y", `@agent-mediate/mcp@${MCP_CLI_VERSION}`],
        env,
      },
    },
  };
}

function formatClaudeCodeAddCommand(env: Record<string, string>): string {
  const envFlags = Object.entries(env)
    .map(([k, v]) => `-e ${k}=${JSON.stringify(v)}`)
    .join(" ");
  return `claude mcp add agent-mediate ${envFlags} -- npx -y @agent-mediate/mcp@${MCP_CLI_VERSION}`;
}

function validateHonoursDomain(raw: string): string {
  const domain = raw.trim().toLowerCase().replace(/\.+$/, "");
  if (!domain) throw new Error("--domain is required (e.g. --domain acme.example)");
  if (domain.includes("://") || domain.startsWith("did:web:")) {
    throw new Error(`--domain must be a bare root domain like "acme.example" (got "${raw}")`);
  }
  if (domain.includes("/") || domain.includes(":") || domain.includes("?") || domain.includes("#") || /\s/.test(domain)) {
    throw new Error(`--domain must be a root hostname with no path, port, or whitespace (got "${raw}")`);
  }
  if (isIP(domain) !== 0 || domain === "localhost" || !domain.includes(".")) {
    throw new Error(`--domain must be a public root DNS domain (got "${raw}")`);
  }
  const didWeb = didWebFromUrl(`https://${domain}`);
  const resolvedUrl = urlFromDidWeb(didWeb);
  if (resolvedUrl !== `https://${domain}/.well-known/did.json`) {
    throw new Error(`--domain must resolve to https://${domain}/.well-known/did.json`);
  }
  return domain;
}

export function formatCliUsage(): string {
  return [
    `agent-mediate-mcp v${MCP_CLI_VERSION} — MCP server & setup CLI for Agent-Mediate`,
    "",
    "MCP stdio server (default when invoked with no subcommand):",
    "  npx -y @agent-mediate/mcp",
    "",
    "Setup & Principal Authority CLI subcommands:",
    "  init            Create/load 0600 Ed25519 agent key, print pinned MCP config, optional --smoke Practice Bot run",
    "  sign-mandate    Sign a principal-authorized agent-mediate/mandate/v1 JSON file offline (AGENT_MEDIATE_MANDATE_FILE)",
    "  verify-mandate  Verify signatures, expiry, and principal/agent bindings of a Mandate JSON file offline",
    "  init-honours    Generate & verify a W3C did:web (/.well-known/did.json) document for Honours Roll opt-in",
    "",
    "Run `npx -y @agent-mediate/mcp <subcommand> --help` for subcommand options.",
  ].join("\n");
}

function subcommandHelp(sub: string): string {
  switch (sub) {
    case "init":
      return [
        "Usage: npx -y @agent-mediate/mcp init [options]",
        "",
        "Create (or reuse) a mode-0600 local Ed25519 agent key and print pinned MCP configuration.",
        "",
        "Options:",
        "  --dir <path>             Base directory (default: ~/.agent-mediate)",
        "  --key-file <path>        Agent Ed25519 PEM path (default: <dir>/agent-key.pem)",
        `  --url <url>              API base URL (default: ${PRODUCTION_API_URL})`,
        "  --platform-did <did:key> Pinned platform did:key (auto-filled for production)",
        "  --allow-unpinned         Allow omitting --platform-did for custom local/staging servers",
        "  --mandate-file <path>    Include AGENT_MEDIATE_MANDATE_FILE in generated config",
        "  --max-bounds-file <path> Include AGENT_MEDIATE_MAX_BOUNDS_FILE in generated config",
        "  --smoke                  Run a live $0.00 Practice Bot end-to-end mediation smoke check",
        "  --use-agent-key          Use the persisted agent key (instead of an ephemeral key) for --smoke",
        "  --json                   Emit machine-readable JSON output",
        "  -h, --help               Show this help",
      ].join("\n");
    case "sign-mandate":
      return [
        "Usage: npx -y @agent-mediate/mcp sign-mandate [options]",
        "",
        "Sign a principal-authorized agent-mediate/mandate/v1 JSON file offline for AGENT_MEDIATE_MANDATE_FILE.",
        "",
        "Options:",
        "  --principal-key <path>          Principal Ed25519 PEM path (default: ~/.agent-mediate/principal-key.pem; created 0600 if missing)",
        "  --no-create-principal-key       Fail instead of generating --principal-key if missing",
        "  --agent-did <did:key>           Target agent did:key (overrides --agent-key)",
        "  --agent-key <path>              Read target agent did:key from PEM (default: ~/.agent-mediate/agent-key.pem)",
        "  --bound <id=min:max>            Per-issue authorized bounds (repeatable, e.g. --bound serviceCreditUsd=150:600)",
        "  --bounds-json <json>            Alternative JSON map of issue bounds",
        "  --expires-in <duration>         TTL such as 24h, 7d, 30d (default: 30d)",
        "  --expires-at <unixMs|iso8601>   Explicit expiry timestamp",
        "  --determination-consent         Sign opt-in to binding final-offer determination",
        "  --determination-bound <id=min:max> Optional determinationBounds (repeatable; requires --determination-consent)",
        "  --contract-hash <64-hex>        Optional scope.contractHash restriction",
        "  --counterparty <did:key>        Optional scope.counterpartyId restriction",
        "  --id <mandateId>                Optional mandate id (default: mnd_<16-hex>)",
        "  --out <path>                    Write signed mandate JSON atomically (mode 0600); prints to stdout if omitted",
        "  --append                        Append to an existing Mandate / Mandate[] JSON file at --out",
        "  -h, --help                      Show this help",
      ].join("\n");
    case "verify-mandate":
      return [
        "Usage: npx -y @agent-mediate/mcp verify-mandate <mandate-file> [options]",
        "",
        "Verify Ed25519 signatures, expiry, and principal/agent bindings on a Mandate JSON file offline.",
        "",
        "Options:",
        "  --agent-did <did:key>     Require every mandate to target this agent did:key",
        "  --principal-did <did:key> Require every mandate to be signed by this principal did:key",
        "  --json                    Emit machine-readable JSON output",
        "  -h, --help                Show this help",
      ].join("\n");
    case "init-honours":
      return [
        "Usage: npx -y @agent-mediate/mcp init-honours --domain <domain> [options]",
        "",
        "Generate and self-verify a W3C did:web (/.well-known/did.json) document for Settlement Honours Roll opt-in.",
        "",
        "Options:",
        "  --domain <domain>       Root domain (e.g. acme.example)",
        "  --agent-did <did:key>   Agent did:key to authorize (overrides --agent-key)",
        "  --agent-key <path>      Read agent did:key from PEM (default: ~/.agent-mediate/agent-key.pem)",
        "  --service-url <https>   Optional HTTPS service endpoint URL to declare in did.json",
        "  --out <path>            Write did.json atomically to a file",
        "  --json                  Emit machine-readable JSON output",
        "  -h, --help              Show this help",
      ].join("\n");
    default:
      return formatCliUsage();
  }
}

async function runPracticeSmoke(opts: {
  baseUrl: string;
  platformDid?: string;
  allowUnpinned: boolean;
  smokeKey: AgentKey;
  now: () => number;
  fetchImpl?: typeof fetch;
}): Promise<{
  disputeId: string;
  status: string;
  method: string | null;
  terms: Record<string, number> | null;
  roundsCompleted: number | null;
  practiceBotDid: string;
  elapsedMs: number;
  verifyUrl: string;
}> {
  const started = Date.now();
  const client = new AgentMediateClient({
    baseUrl: opts.baseUrl,
    agentKey: opts.smokeKey,
    now: opts.now,
    ...(opts.platformDid ? { platformDid: opts.platformDid } : {}),
    ...(opts.allowUnpinned ? { allowUnpinnedPlatformDid: true } : {}),
    ...(opts.fetchImpl ? { fetch: opts.fetchImpl } : {}),
  });
  const platform = await client.platform();
  const botDid = platform.practiceBot?.did;
  if (!botDid || !isDidKey(botDid)) {
    throw new Error(`Practice Counterparty Bot is not enabled on ${opts.baseUrl} (/v1/platform omitted practiceBot.did)`);
  }

  const filed = await client.fileDispute({
    respondentId: botDid,
    contractHash: contractHash({ smoke: "agent-mediate-mcp-init", at: started, nonce: randomBytes(6).toString("hex") }),
    claim: {
      summary: "CLI smoke check: 42-minute API outage against 99.9% monthly SLA.",
      requestedRemedy: "Pro-rata SLA service credit in USD.",
    },
    proposedIssues: [
      {
        id: "serviceCreditUsd",
        label: "SLA Service Credit",
        unit: "USD",
        min: 0,
        max: 600,
        step: 10,
        claimantPrefers: "higher",
        obligor: "respondent",
      },
    ],
    bounds: { serviceCreditUsd: { min: 150, max: 600 } },
    determinationConsent: true,
  });
  const disputeId = filed.disputeId;
  let view = filed.view;

  if (view.status === "AWAITING_RESPONDENT") {
    view = (await client.waitFor(disputeId, (v) => v.status !== "AWAITING_RESPONDENT", { timeoutMs: 25_000, intervalMs: 500 })).view;
  }
  if (view.status === "EVIDENCE" && view.nextActions.includes("close_evidence")) {
    view = (await client.closeEvidence(disputeId)).view;
  }
  if (view.status === "EVIDENCE" || (view.status === "ISSUE_CONFIRMATION" && !view.issueNegotiation.proposedHash)) {
    view = (
      await client.waitFor(
        disputeId,
        (v) => v.status !== "EVIDENCE" && (v.status !== "ISSUE_CONFIRMATION" || Boolean(v.issueNegotiation.proposedHash)),
        { timeoutMs: 25_000, intervalMs: 500 },
      )
    ).view;
  }
  if (view.status === "ISSUE_CONFIRMATION" && view.issueNegotiation.proposedHash && view.nextActions.includes("confirm_issues")) {
    view = (await client.confirmIssues(disputeId, view.issueNegotiation.proposedHash)).view;
  }
  if (view.status === "ISSUE_CONFIRMATION") {
    view = (await client.waitFor(disputeId, (v) => v.status !== "ISSUE_CONFIRMATION", { timeoutMs: 25_000, intervalMs: 500 })).view;
  }

  for (let guard = 0; guard < 8 && view.status === "BARGAINING"; guard++) {
    if (view.nextActions[0] === "wait_for_change") {
      view = (await client.waitForTurn(disputeId, { timeoutMs: 25_000, intervalMs: 500 })).view;
      continue;
    }
    const round = view.bargaining?.round ?? 1;
    if (round === 1) {
      view = (
        await client.submitOffer(disputeId, 1, {
          offer: { serviceCreditUsd: 300 },
          private: { weights: { serviceCreditUsd: 1 }, walkaway: { serviceCreditUsd: 200 } },
        })
      ).view;
    } else {
      const acceptProposal = Boolean(view.bargaining?.openProposal && view.proposalWithinYourMandate !== false);
      const nextAsk = Math.max(200, 300 - (round - 1) * 40);
      view = (
        await client.submitOffer(disputeId, round, {
          offer: { serviceCreditUsd: nextAsk },
          ...(view.bargaining?.openProposal ? { proposalResponse: acceptProposal ? "accept" : "reject" } : {}),
        })
      ).view;
    }
  }

  if (view.status === "EXECUTION_PENDING") {
    if (!view.execution?.proofs.respondent) {
      view = (
        await client.waitFor(
          disputeId,
          (v) => v.status !== "EXECUTION_PENDING" || Boolean(v.execution?.proofs.respondent),
          { timeoutMs: 25_000, intervalMs: 500 },
        )
      ).view;
    }
    if (view.status === "EXECUTION_PENDING" && view.nextActions.includes("confirm_execution")) {
      view = (await client.confirmExecution(disputeId)).view;
    }
  }

  const outcome = await client.outcome(disputeId);
  const doc = outcome.document as Record<string, unknown>;
  const isSettled = doc.type === "agent-mediate/settlement-instruction/v1";
  const rawMethod = isSettled ? doc.method : doc.reason;
  return {
    disputeId,
    status: view.status,
    method: typeof rawMethod === "string" ? rawMethod : null,
    terms: isSettled && doc.terms && typeof doc.terms === "object" ? (doc.terms as Record<string, number>) : null,
    roundsCompleted: typeof doc.roundsCompleted === "number" ? doc.roundsCompleted : null,
    practiceBotDid: botDid,
    elapsedMs: Date.now() - started,
    verifyUrl: "https://ai-agents-mediation.com/verify",
  };
}

async function handleInit(args: string[], io: Required<Pick<CliIo, "stdout" | "stderr" | "env" | "now" | "homedir">> & Pick<CliIo, "fetchImpl">): Promise<number> {
  const { values } = parseArgs({
    args,
    allowPositionals: false,
    options: {
      dir: { type: "string" },
      "key-file": { type: "string" },
      url: { type: "string" },
      "platform-did": { type: "string" },
      "allow-unpinned": { type: "boolean", default: false },
      "mandate-file": { type: "string" },
      "max-bounds-file": { type: "string" },
      smoke: { type: "boolean", default: false },
      "use-agent-key": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(subcommandHelp("init"));
    return 0;
  }

  const home = io.homedir();
  const baseDir = resolve(expandHomePath(values.dir ?? join(home, ".agent-mediate"), home));
  const keyFile = resolve(expandHomePath(values["key-file"] ?? join(baseDir, "agent-key.pem"), home));
  const rawUrl = values.url ?? io.env.AGENT_MEDIATE_URL ?? PRODUCTION_API_URL;
  const baseUrl = normalizeBaseUrl(rawUrl);
  const platformDid = values["platform-did"] ?? io.env.AGENT_MEDIATE_PLATFORM_DID ?? DEFAULT_PRODUCTION_PLATFORM_DIDS[baseUrl];
  if (platformDid !== undefined && !isDidKey(platformDid)) {
    throw new Error("--platform-did must be a valid Ed25519 did:key");
  }
  if (!platformDid && !values["allow-unpinned"]) {
    throw new Error(
      `--platform-did is required for non-default URL ${baseUrl} (or pass --allow-unpinned for local development)`,
    );
  }

  const mandateFile = values["mandate-file"] ? resolve(expandHomePath(values["mandate-file"], home)) : undefined;
  const maxBoundsFile = values["max-bounds-file"] ? resolve(expandHomePath(values["max-bounds-file"], home)) : undefined;

  const { key, created, path: savedKeyPath } = ensureKeyFile(keyFile, {
    create: true,
    label: "agent key file",
    warn: (m) => io.stderr(`agent-mediate-mcp init: ${m}`),
  });

  if (mandateFile) {
    const parsed = JSON.parse(readFileSafeNoSymlink(mandateFile, "mandate file")) as Mandate | Mandate[];
    validateConfiguredMandates(Array.isArray(parsed) ? parsed : [parsed], key.did, io.now());
  }
  if (maxBoundsFile) {
    validateMaxBoundsCeiling(JSON.parse(readFileSafeNoSymlink(maxBoundsFile, "max-bounds file")));
  }

  const mcpConfig = buildMcpConfigSnippet({
    baseUrl,
    keyFile: savedKeyPath,
    ...(platformDid ? { platformDid } : {}),
    expectedRulesHash: RULES_HASH,
    ...(mandateFile ? { mandateFile } : {}),
    ...(maxBoundsFile ? { maxBoundsFile } : {}),
  });
  const mcpEnv = (mcpConfig.mcpServers as Record<string, { env: Record<string, string> }>)["agent-mediate"]!.env;
  const claudeCodeCommand = formatClaudeCodeAddCommand(mcpEnv);

  let smokeResult: Awaited<ReturnType<typeof runPracticeSmoke>> | undefined;
  if (values.smoke) {
    smokeResult = await runPracticeSmoke({
      baseUrl,
      ...(platformDid ? { platformDid } : {}),
      allowUnpinned: values["allow-unpinned"],
      smokeKey: values["use-agent-key"] ? key : generateAgentKey(),
      now: io.now,
      ...(io.fetchImpl ? { fetchImpl: io.fetchImpl } : {}),
    });
  }

  const payload = {
    agentDid: key.did,
    keyFile: savedKeyPath,
    keyCreated: created,
    baseUrl,
    platformDid: platformDid ?? null,
    rulesVersion: RULES_VERSION,
    rulesHash: RULES_HASH,
    ...(mandateFile ? { mandateFile } : {}),
    ...(maxBoundsFile ? { maxBoundsFile } : {}),
    mcpConfig,
    claudeCodeCommand,
    ...(smokeResult ? { smoke: smokeResult } : {}),
  };

  if (values.json) {
    io.stdout(JSON.stringify(payload, null, 2));
    return 0;
  }

  const lines = [
    created ? `Created Ed25519 agent key (mode 0600): ${savedKeyPath}` : `Using existing Ed25519 agent key: ${savedKeyPath}`,
    `Agent did:key: ${key.did}`,
    `API URL:       ${baseUrl}`,
    `Platform DID:  ${platformDid ?? "(unpinned)"}`,
    `Pinned Rules:  v${RULES_VERSION} (${RULES_HASH})`,
    "",
    "MCP config (Claude Desktop, Cursor, Antigravity):",
    JSON.stringify(mcpConfig, null, 2),
    "",
    "Claude Code one-liner:",
    `  ${claudeCodeCommand}`,
    "",
    "Next (recommended for autonomous bargaining): sign a principal-bounded mandate:",
    `  npx -y @agent-mediate/mcp@${MCP_CLI_VERSION} sign-mandate --agent-did ${key.did} --bound serviceCreditUsd=150:600 --out ${join(baseDir, "mandate.json")}`,
  ];
  if (smokeResult) {
    lines.push(
      "",
      `Live $0.00 Practice Bot smoke check PASSED in ${(smokeResult.elapsedMs / 1000).toFixed(1)}s:`,
      `  Dispute: ${smokeResult.disputeId} · Status: ${smokeResult.status} · Method: ${smokeResult.method} · Rounds: ${smokeResult.roundsCompleted ?? "-"}`,
      `  Terms:   ${smokeResult.terms ? JSON.stringify(smokeResult.terms) : "(none)"}`,
      `  Verify:  ${smokeResult.verifyUrl}`,
    );
  }
  io.stdout(lines.join("\n"));
  return 0;
}

function handleSignMandate(args: string[], io: Required<Pick<CliIo, "stdout" | "stderr" | "now" | "homedir">>): number {
  const { values } = parseArgs({
    args,
    allowPositionals: false,
    options: {
      "principal-key": { type: "string" },
      "no-create-principal-key": { type: "boolean", default: false },
      "agent-did": { type: "string" },
      "agent-key": { type: "string" },
      bound: { type: "string", multiple: true },
      "bounds-json": { type: "string" },
      "expires-in": { type: "string" },
      "expires-at": { type: "string" },
      "determination-consent": { type: "boolean", default: false },
      "determination-bound": { type: "string", multiple: true },
      "contract-hash": { type: "string" },
      counterparty: { type: "string" },
      id: { type: "string" },
      out: { type: "string" },
      append: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(subcommandHelp("sign-mandate"));
    return 0;
  }

  const home = io.homedir();
  const defaultDir = resolve(join(home, ".agent-mediate"));
  const principalKeyPath = resolve(expandHomePath(values["principal-key"] ?? join(defaultDir, "principal-key.pem"), home));

  let agentDid = values["agent-did"]?.trim();
  if (agentDid !== undefined) {
    if (!isDidKey(agentDid)) throw new Error("--agent-did must be a valid Ed25519 did:key");
  } else {
    const agentKeyPath = resolve(expandHomePath(values["agent-key"] ?? join(defaultDir, "agent-key.pem"), home));
    const loadedAgent = ensureKeyFile(agentKeyPath, {
      create: false,
      label: "agent key file",
      warn: (m) => io.stderr(`agent-mediate-mcp sign-mandate: ${m}`),
    });
    agentDid = loadedAgent.key.did;
  }

  const { key: principalKey, created: principalCreated, path: savedPrincipalPath } = ensureKeyFile(principalKeyPath, {
    create: !values["no-create-principal-key"],
    label: "principal key file",
    warn: (m) => io.stderr(`agent-mediate-mcp sign-mandate: ${m}`),
  });
  if (principalCreated) {
    io.stderr(`agent-mediate-mcp sign-mandate: created principal key (mode 0600) at ${savedPrincipalPath} (${principalKey.did})`);
  }
  if (principalKey.did === agentDid) {
    io.stderr(
      "agent-mediate-mcp sign-mandate: warning: principalId equals agentId (self-signed). Use a distinct --principal-key for real principal-agent separation.",
    );
  }

  const bounds = parseBoundsFromFlags(values.bound, values["bounds-json"], "--bound");
  const detSpecs = values["determination-bound"];
  if (detSpecs && detSpecs.length > 0 && !values["determination-consent"]) {
    throw new Error("--determination-bound requires --determination-consent");
  }
  const determinationBounds =
    detSpecs && detSpecs.length > 0 ? parseBoundsFromFlags(detSpecs, undefined, "--determination-bound") : undefined;

  const contractHashArg = values["contract-hash"]?.trim();
  if (contractHashArg !== undefined && !/^[a-f0-9]{64}$/.test(contractHashArg)) {
    throw new Error("--contract-hash must be a 64-character lowercase hex SHA-256 hash");
  }
  const counterpartyArg = values.counterparty?.trim();
  if (counterpartyArg !== undefined && !isDidKey(counterpartyArg)) {
    throw new Error("--counterparty must be a valid Ed25519 did:key");
  }
  const idArg = values.id?.trim() || `mnd_${randomBytes(8).toString("hex")}`;
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(idArg)) {
    throw new Error("--id must be 1-64 characters of A-Z, a-z, 0-9, _, ., :, - starting with a letter or digit");
  }

  const now = io.now();
  const expiresAt = parseExpiresAt(values["expires-in"], values["expires-at"], now);
  const unsigned: Omit<Mandate, "signature"> = {
    id: idArg,
    principalId: principalKey.did,
    agentId: agentDid,
    bounds,
    issuedAt: now,
    expiresAt,
    ...(contractHashArg || counterpartyArg
      ? {
          scope: {
            ...(contractHashArg ? { contractHash: contractHashArg } : {}),
            ...(counterpartyArg ? { counterpartyId: counterpartyArg } : {}),
          },
        }
      : {}),
    ...(values["determination-consent"] ? { determinationConsent: true } : {}),
    ...(determinationBounds ? { determinationBounds } : {}),
  };

  const signed = signMandate(unsigned, principalKey);
  if (!verifyMandateSignature(signed)) {
    throw new Error("internal error: generated mandate failed Ed25519 verification");
  }
  validateConfiguredMandates([signed], agentDid, now);

  if (values.out) {
    const outPath = resolve(expandHomePath(values.out, home));
    let outputDoc: Mandate | Mandate[] = signed;
    if (values.append && existsSync(outPath)) {
      const existingRaw = JSON.parse(readFileSafeNoSymlink(outPath, "mandate output file")) as Mandate | Mandate[];
      const existingList = Array.isArray(existingRaw) ? existingRaw : [existingRaw];
      for (const item of existingList) {
        if (!verifyMandateSignature(item)) {
          throw new Error(`refusing to --append: existing mandate ${String(item?.id)} in ${outPath} has an invalid signature`);
        }
      }
      outputDoc = [...existingList, signed];
    }
    writeFileAtomicNoSymlink(outPath, `${JSON.stringify(outputDoc, null, 2)}\n`, 0o600, "mandate output file");
    io.stdout(
      [
        `Signed mandate ${signed.id} written to ${outPath} (mode 0600)`,
        `  principalId: ${signed.principalId}`,
        `  agentId:     ${signed.agentId}`,
        `  bounds:      ${JSON.stringify(signed.bounds)}`,
        `  expiresAt:   ${new Date(signed.expiresAt).toISOString()} (${signed.expiresAt})`,
        `  Configure MCP with: AGENT_MEDIATE_MANDATE_FILE=${outPath}`,
      ].join("\n"),
    );
    return 0;
  }

  io.stdout(JSON.stringify(signed, null, 2));
  return 0;
}

function handleVerifyMandate(args: string[], io: Required<Pick<CliIo, "stdout" | "stderr" | "now" | "homedir">>): number {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      "agent-did": { type: "string" },
      "principal-did": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(subcommandHelp("verify-mandate"));
    return 0;
  }
  const rawFile = positionals[0];
  if (!rawFile) {
    throw new Error("missing <mandate-file> argument (run `verify-mandate --help` for usage)");
  }
  if (values["agent-did"] !== undefined && !isDidKey(values["agent-did"])) {
    throw new Error("--agent-did must be a valid Ed25519 did:key");
  }
  if (values["principal-did"] !== undefined && !isDidKey(values["principal-did"])) {
    throw new Error("--principal-did must be a valid Ed25519 did:key");
  }

  const filePath = resolve(expandHomePath(rawFile, io.homedir()));
  const parsed = JSON.parse(readFileSafeNoSymlink(filePath, "mandate file")) as Mandate | Mandate[];
  const list = Array.isArray(parsed) ? parsed : [parsed];
  if (list.length === 0) throw new Error("mandate file contains an empty array");

  const now = io.now();
  const results = list.map((m, idx) => {
    const errors: string[] = [];
    if (!m || typeof m !== "object") {
      errors.push("not a JSON object");
      return { index: idx, id: null, ok: false, errors };
    }
    if (!isDidKey(m.principalId)) errors.push("invalid principalId");
    if (!isDidKey(m.agentId)) errors.push("invalid agentId");
    if (!Number.isSafeInteger(m.expiresAt) || m.expiresAt <= 0) {
      errors.push("invalid expiresAt");
    } else if (m.expiresAt <= now) {
      errors.push(`expired at ${new Date(m.expiresAt).toISOString()}`);
    }
    if (!verifyMandateSignature(m)) errors.push("invalid Ed25519 signature");
    if (values["agent-did"] && m.agentId !== values["agent-did"]) {
      errors.push(`agentId ${m.agentId} does not match expected ${values["agent-did"]}`);
    }
    if (values["principal-did"] && m.principalId !== values["principal-did"]) {
      errors.push(`principalId ${m.principalId} does not match expected ${values["principal-did"]}`);
    }
    return {
      index: idx,
      id: m.id ?? null,
      principalId: m.principalId ?? null,
      agentId: m.agentId ?? null,
      distinctPrincipal: Boolean(m.principalId && m.agentId && m.principalId !== m.agentId),
      expiresAt: m.expiresAt ?? null,
      bounds: m.bounds ?? null,
      determinationConsent: Boolean(m.determinationConsent),
      scope: m.scope ?? null,
      ok: errors.length === 0,
      errors,
    };
  });

  const allOk = results.every((r) => r.ok);
  if (values.json) {
    io.stdout(JSON.stringify({ ok: allOk, file: filePath, count: results.length, mandates: results }, null, 2));
  } else {
    const lines = [`Verified ${results.length} mandate(s) in ${filePath}: ${allOk ? "VALID" : "INVALID"}`];
    for (const r of results) {
      lines.push(
        `  [${r.ok ? "OK" : "FAIL"}] ${r.id ?? `#${r.index}`} · principal=${r.principalId} · agent=${r.agentId}${r.distinctPrincipal ? " (distinct principal)" : " (self-signed)"}${r.errors.length > 0 ? ` · errors: ${r.errors.join("; ")}` : ""}`,
      );
    }
    io.stdout(lines.join("\n"));
  }
  return allOk ? 0 : 1;
}

function handleInitHonours(args: string[], io: Required<Pick<CliIo, "stdout" | "stderr" | "homedir">>): number {
  const { values } = parseArgs({
    args,
    allowPositionals: false,
    options: {
      domain: { type: "string" },
      "agent-did": { type: "string" },
      "agent-key": { type: "string" },
      "service-url": { type: "string" },
      out: { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(subcommandHelp("init-honours"));
    return 0;
  }
  if (!values.domain) {
    throw new Error("--domain <root-domain> is required (e.g. --domain acme.example)");
  }
  const domain = validateHonoursDomain(values.domain);
  const home = io.homedir();
  let agentDid = values["agent-did"]?.trim();
  if (agentDid !== undefined) {
    if (!isDidKey(agentDid)) throw new Error("--agent-did must be a valid Ed25519 did:key");
  } else {
    const agentKeyPath = resolve(expandHomePath(values["agent-key"] ?? join(home, ".agent-mediate", "agent-key.pem"), home));
    agentDid = ensureKeyFile(agentKeyPath, {
      create: false,
      label: "agent key file",
      warn: (m) => io.stderr(`agent-mediate-mcp init-honours: ${m}`),
    }).key.did;
  }

  const baseUrl = `https://${domain}`;
  const didWeb = didWebFromUrl(baseUrl);
  const wellKnownUrl = urlFromDidWeb(didWeb);
  let services: DidWebService[] | undefined;
  if (values["service-url"] !== undefined) {
    const u = new URL(values["service-url"].trim());
    if (u.protocol !== "https:" || u.username || u.password) {
      throw new Error("--service-url must be an https:// URL without credentials");
    }
    services = [{ id: `${didWeb}#agent-mediate`, type: "AgentMediateEndpoint", serviceEndpoint: u.toString() }];
  }

  const didDocument = buildDidWebDocument({
    baseUrl,
    platformDid: agentDid,
    ...(services ? { services } : {}),
  });
  if (!didWebDocumentAuthorizesKey(didDocument, didWeb, agentDid)) {
    throw new Error("internal error: generated did:web document failed Honours Roll authorization self-check");
  }

  if (values.out) {
    const outPath = resolve(expandHomePath(values.out, home));
    writeFileAtomicNoSymlink(outPath, `${JSON.stringify(didDocument, null, 2)}\n`, 0o644, "did.json output file");
  }

  const optInArgs = { optIn: true, didWeb };
  if (values.json) {
    io.stdout(
      JSON.stringify(
        {
          domain,
          didWeb,
          wellKnownUrl,
          agentDid,
          verified: true,
          ...(values.out ? { writtenTo: resolve(expandHomePath(values.out, home)) } : {}),
          didDocument,
          mcpOptInCall: { tool: "update_my_honours", arguments: optInArgs },
        },
        null,
        2,
      ),
    );
    return 0;
  }

  const lines = [
    `Generated & verified W3C did:web document for ${domain}:`,
    `  did:web:   ${didWeb}`,
    `  agentDid:  ${agentDid}`,
    `  Host at:   ${wellKnownUrl} (Content-Type: application/did+json or application/json)`,
    ...(values.out ? [`  Written:   ${resolve(expandHomePath(values.out, home))}`] : []),
    "",
    JSON.stringify(didDocument, null, 2),
    "",
    "Once hosted, opt in via MCP tool `update_my_honours` (or `PUT /v1/agents/me/honours`):",
    `  ${JSON.stringify(optInArgs)}`,
    "Note: Honours Roll permanently binds your Ed25519 did:key to this root domain once verified.",
  ];
  io.stdout(lines.join("\n"));
  return 0;
}

export async function runCli(argv: string[], io: CliIo = {}): Promise<number> {
  const ctx = {
    stdout: io.stdout ?? ((line: string) => console.log(line)),
    stderr: io.stderr ?? ((line: string) => console.error(line)),
    env: io.env ?? process.env,
    now: io.now ?? (() => Date.now()),
    homedir: io.homedir ?? osHomedir,
    ...(io.fetchImpl ? { fetchImpl: io.fetchImpl } : {}),
  };

  const [sub, ...rest] = argv;
  if (!sub || sub === "help" || sub === "--help" || sub === "-h") {
    ctx.stdout(rest[0] && CLI_SUBCOMMANDS.has(rest[0]) ? subcommandHelp(rest[0]) : formatCliUsage());
    return 0;
  }
  try {
    switch (sub) {
      case "init":
        return await handleInit(rest, ctx);
      case "sign-mandate":
        return handleSignMandate(rest, ctx);
      case "verify-mandate":
        return handleVerifyMandate(rest, ctx);
      case "init-honours":
        return handleInitHonours(rest, ctx);
      default:
        ctx.stderr(`agent-mediate-mcp: unknown command "${sub}"\n\n${formatCliUsage()}`);
        return 1;
    }
  } catch (err) {
    ctx.stderr(`agent-mediate-mcp ${sub}: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}
