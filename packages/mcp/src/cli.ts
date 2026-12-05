/**
 * Operator & developer setup CLI for `@agent-mediate/mcp`.
 *
 * Subcommands (invoked via `npx -y @agent-mediate/mcp <subcommand>`):
 *   - `init`            Generate/verify local 0600 Ed25519 key, emit pinned MCP config, optional `$0.00` Practice Bot smoke check
 *   - `doctor`          Diagnose key permissions (0600), @target-uri signing, platformDid/rulesHash pins, /v1/platform clock skew, and optional --live Practice Bot round-trip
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
  HISTORICAL_RULES_HASHES,
  isDidKey,
  MAX_CLOCK_SKEW_SECONDS,
  normalizeBaseUrl,
  PRODUCTION_APEX_URL,
  PRODUCTION_API_URL,
  RULES_HASH,
  RULES_VERSION,
  signMandate,
  signRequest,
  urlFromDidWeb,
  verifyDisputeActionTarget,
  verifyMandateSignature,
  verifyRequest,
  type AgentKey,
  type DidWebService,
  type Mandate,
} from "@agent-mediate/sdk";
import { MCP_VERSION, validateConfiguredMandates, validateMaxBoundsCeiling } from "./index.ts";

export const MCP_CLI_VERSION = MCP_VERSION;
export const CLI_SUBCOMMANDS: ReadonlySet<string> = new Set([
  "init",
  "doctor",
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
    "  doctor          Diagnose local key mode, @target-uri signing, pins, /v1/platform clock skew, and --live Practice Bot",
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
    case "doctor":
      return [
        "Usage: npx -y @agent-mediate/mcp doctor [options]",
        "",
        "Diagnose agent key permissions (0600), RFC 9421 @target-uri signing, platformDid & rulesHash pins,",
        "clock skew against /v1/platform, and optional live $0.00 Practice Bot round-trip.",
        "",
        "Options:",
        "  --key-file <path>              Agent Ed25519 PEM path (default: $AGENT_MEDIATE_AGENT_KEY_FILE or ~/.agent-mediate/agent-key.pem)",
        `  --url <url>                    API base URL (default: $AGENT_MEDIATE_URL or ${PRODUCTION_API_URL})`,
        "  --platform-did <did:key>       Expected platform did:key pin (default: $AGENT_MEDIATE_PLATFORM_DID or production pin)",
        "  --expected-rules-hash <64-hex> Expected mechanism rulesHash pin (default: $AGENT_MEDIATE_EXPECTED_RULES_HASH or SDK RULES_HASH)",
        "  --mandate-file <path>          Optional Mandate JSON file to validate",
        "  --max-bounds-file <path>       Optional max-bounds ceiling JSON file to validate",
        "  --allow-unpinned               Allow omitting --platform-did for custom local/staging servers",
        "  --offline                      Skip /v1/platform reachability and clock-skew HTTP checks",
        "  --live                         Run a live $0.00 Practice Bot mediation round-trip through HONORED",
        "  --use-agent-key                Use the persisted agent key (instead of an ephemeral key) for --live",
        "  --json                         Emit machine-readable JSON report",
        "  -h, --help                     Show this help",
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
  const doc = outcome.document;
  const isSettled = doc.type === "agent-mediate/settlement-instruction/v1";
  return {
    disputeId,
    status: view.status,
    method: isSettled ? doc.method : doc.reason,
    terms: isSettled ? doc.terms : null,
    roundsCompleted: doc.roundsCompleted,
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

export interface DoctorCheck {
  id: string;
  status: "ok" | "warn" | "fail" | "skip";
  detail: string;
  remediation?: string;
}

async function handleDoctor(
  args: string[],
  io: Required<Pick<CliIo, "stdout" | "stderr" | "env" | "now" | "homedir">> & Pick<CliIo, "fetchImpl">,
): Promise<number> {
  const { values } = parseArgs({
    args,
    allowPositionals: false,
    options: {
      "key-file": { type: "string" },
      url: { type: "string" },
      "platform-did": { type: "string" },
      "expected-rules-hash": { type: "string" },
      "mandate-file": { type: "string" },
      "max-bounds-file": { type: "string" },
      "allow-unpinned": { type: "boolean", default: false },
      offline: { type: "boolean", default: false },
      live: { type: "boolean", default: false },
      "use-agent-key": { type: "boolean", default: false },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(subcommandHelp("doctor"));
    return 0;
  }
  if (values.offline && values.live) {
    throw new Error("cannot combine --offline and --live");
  }

  const home = io.homedir();
  const checks: DoctorCheck[] = [];
  const now = io.now();

  // 1. Agent key file & POSIX 0600 permissions
  const rawKeyPath = values["key-file"] ?? io.env.AGENT_MEDIATE_AGENT_KEY_FILE ?? join(home, ".agent-mediate", "agent-key.pem");
  const keyFile = resolve(expandHomePath(rawKeyPath, home));
  let loadedKey: AgentKey | null = null;
  const parentDir = dirname(keyFile);
  if (parentDir && existsSync(parentDir) && lstatSync(parentDir).isSymbolicLink()) {
    checks.push({
      id: "agent_key",
      status: "fail",
      detail: `Key parent directory ${parentDir} is a symbolic link`,
      remediation: `Move your key into a real 0700 directory and set AGENT_MEDIATE_AGENT_KEY_FILE`,
    });
  } else if (!existsSync(keyFile)) {
    checks.push({
      id: "agent_key",
      status: "fail",
      detail: `Agent key file does not exist at ${keyFile}`,
      remediation: `Run: npx -y @agent-mediate/mcp@${MCP_CLI_VERSION} init --key-file ${JSON.stringify(keyFile)}`,
    });
  } else {
    const st = lstatSync(keyFile);
    if (st.isSymbolicLink() || !st.isFile()) {
      checks.push({
        id: "agent_key",
        status: "fail",
        detail: `Agent key path ${keyFile} is not a regular non-symlink file`,
        remediation: `Replace ${keyFile} with a regular mode-0600 Ed25519 PKCS#8 PEM file`,
      });
    } else {
      try {
        loadedKey = agentKeyFromPem(readFileSync(keyFile, "utf8"));
        const mode = process.platform !== "win32" ? st.mode & 0o777 : 0o600;
        if (process.platform !== "win32" && (mode & 0o077) !== 0) {
          checks.push({
            id: "agent_key",
            status: "fail",
            detail: `Valid key (${loadedKey.did}) at ${keyFile} has permissive mode 0${mode.toString(8)} (expected 0600)`,
            remediation: `Run: chmod 0600 ${JSON.stringify(keyFile)}`,
          });
        } else {
          checks.push({
            id: "agent_key",
            status: "ok",
            detail: `Valid Ed25519 key (${loadedKey.did}) at ${keyFile} (mode 0600)`,
          });
        }
      } catch (err) {
        checks.push({
          id: "agent_key",
          status: "fail",
          detail: `Failed to parse Ed25519 PKCS#8 PEM at ${keyFile}: ${(err as Error).message}`,
          remediation: `Regenerate or point --key-file to a valid Ed25519 PKCS#8 PEM (npx -y @agent-mediate/mcp@${MCP_CLI_VERSION} init)`,
        });
      }
    }
  }

  // 2. URL canonicalization & RFC 9421 @target-uri signing match
  const rawUrl = (values.url ?? io.env.AGENT_MEDIATE_URL ?? PRODUCTION_API_URL).trim();
  let baseUrl: string | null = null;
  try {
    baseUrl = normalizeBaseUrl(rawUrl);
    const signKey = loadedKey ?? generateAgentKey();
    const targetUri = `${baseUrl}/v1/disputes`;
    const body = '{"probe":true}';
    const idem = "idem_doctor_probe_01";
    const signedHeaders = signRequest({
      method: "POST",
      targetUri,
      headers: { "idempotency-key": idem },
      body,
      key: signKey,
      created: Math.floor(now / 1000),
      nonce: `doctor_${randomBytes(12).toString("hex")}`,
    });
    const allHeaders: Record<string, string> = { ...signedHeaders, "idempotency-key": idem };
    const verified = verifyRequest({
      method: "POST",
      targetUri,
      header: (n) => allHeaders[n.toLowerCase()] ?? null,
      body,
      now,
    });
    const targetCheck = verified.ok
      ? verifyDisputeActionTarget(verified.proof, {
          expectedDisputeId: "dsp_doctor_probe",
          expectedAction: "file_dispute",
          expectedBaseUrl: baseUrl,
        })
      : { ok: false as const, reason: verified.reason };
    if (!verified.ok || !targetCheck.ok) {
      checks.push({
        id: "target_uri_signing",
        status: "fail",
        detail: `RFC 9421 @target-uri self-check failed: ${!verified.ok ? verified.reason : !targetCheck.ok ? targetCheck.reason : "unknown"}`,
        remediation: `Ensure AGENT_MEDIATE_URL=${PRODUCTION_API_URL} with no trailing slash or path mismatch`,
      });
    } else if (rawUrl.replace(/\/+$/, "") === PRODUCTION_APEX_URL || (rawUrl !== baseUrl && rawUrl.endsWith("/"))) {
      checks.push({
        id: "target_uri_signing",
        status: "warn",
        detail: `Configured URL "${rawUrl}" normalizes to "${baseUrl}" (raw HTTP callers signing "${rawUrl}" would hit 308 or @target-uri mismatch); RFC 9421 self-check passed`,
        remediation: `Set AGENT_MEDIATE_URL=${baseUrl}`,
      });
    } else {
      checks.push({
        id: "target_uri_signing",
        status: "ok",
        detail: `Canonical baseUrl ${baseUrl} & RFC 9421 @target-uri Ed25519 signature self-check passed`,
      });
    }
  } catch (err) {
    checks.push({
      id: "target_uri_signing",
      status: "fail",
      detail: `Invalid API URL "${rawUrl}": ${(err as Error).message}`,
      remediation: `Set AGENT_MEDIATE_URL=${PRODUCTION_API_URL}`,
    });
  }

  // 3. Platform DID, RulesHash & Mandate/Ceiling pins
  const allowUnpinned = values["allow-unpinned"] || io.env.AGENT_MEDIATE_ALLOW_UNPINNED_PLATFORM_DID === "true";
  const rawPlatformDid = values["platform-did"] ?? io.env.AGENT_MEDIATE_PLATFORM_DID ?? (baseUrl ? DEFAULT_PRODUCTION_PLATFORM_DIDS[baseUrl] : undefined);
  const rawExpectedRulesHash = values["expected-rules-hash"] ?? io.env.AGENT_MEDIATE_EXPECTED_RULES_HASH;
  let effectivePlatformDid: string | undefined;
  let effectiveRulesHash: string = RULES_HASH;

  if (rawPlatformDid !== undefined && !isDidKey(rawPlatformDid)) {
    checks.push({
      id: "platform_did_pin",
      status: "fail",
      detail: `Pinned platformDid "${rawPlatformDid}" is not a valid Ed25519 did:key`,
      remediation: `Set AGENT_MEDIATE_PLATFORM_DID=${DEFAULT_PRODUCTION_PLATFORM_DIDS[PRODUCTION_API_URL]}`,
    });
  } else if (!rawPlatformDid && !allowUnpinned) {
    checks.push({
      id: "platform_did_pin",
      status: "fail",
      detail: `No platformDid pinned for custom URL ${baseUrl ?? rawUrl}`,
      remediation: `Pass --platform-did <did:key> (from ${baseUrl ?? rawUrl}/v1/platform) or --allow-unpinned for local dev`,
    });
  } else {
    effectivePlatformDid = rawPlatformDid;
    checks.push({
      id: "platform_did_pin",
      status: effectivePlatformDid ? "ok" : "warn",
      detail: effectivePlatformDid ? `Pinned platformDid: ${effectivePlatformDid}` : `Unpinned platformDid (--allow-unpinned enabled)`,
      ...(effectivePlatformDid ? {} : { remediation: `Pin AGENT_MEDIATE_PLATFORM_DID=<did:key> before production use` }),
    });
  }

  if (rawExpectedRulesHash !== undefined && !/^[a-f0-9]{64}$/.test(rawExpectedRulesHash)) {
    checks.push({
      id: "rules_hash_pin",
      status: "fail",
      detail: `Expected rulesHash "${rawExpectedRulesHash}" is not a 64-char lowercase hex SHA-256`,
      remediation: `Set AGENT_MEDIATE_EXPECTED_RULES_HASH=${RULES_HASH}`,
    });
  } else if (rawExpectedRulesHash !== undefined && rawExpectedRulesHash !== RULES_HASH) {
    effectiveRulesHash = rawExpectedRulesHash;
    const histVer = Object.entries(HISTORICAL_RULES_HASHES).find(([, h]) => h === rawExpectedRulesHash)?.[0];
    checks.push({
      id: "rules_hash_pin",
      status: "warn",
      detail: `Pinned rulesHash (${rawExpectedRulesHash}${histVer ? `, historical v${histVer}` : ""}) differs from local SDK RULES_HASH v${RULES_VERSION} (${RULES_HASH})`,
      remediation: `Update AGENT_MEDIATE_EXPECTED_RULES_HASH=${RULES_HASH} or upgrade @agent-mediate/mcp to match the server`,
    });
  } else {
    checks.push({
      id: "rules_hash_pin",
      status: "ok",
      detail: `Rules pin v${RULES_VERSION} (${RULES_HASH})`,
    });
  }

  const rawMandateFile = values["mandate-file"] ?? io.env.AGENT_MEDIATE_MANDATE_FILE;
  if (rawMandateFile) {
    const mPath = resolve(expandHomePath(rawMandateFile, home));
    try {
      const parsed = JSON.parse(readFileSafeNoSymlink(mPath, "mandate file")) as Mandate | Mandate[];
      const list = Array.isArray(parsed) ? parsed : [parsed];
      if (loadedKey) {
        validateConfiguredMandates(list, loadedKey.did, now);
      } else {
        for (const m of list) {
          if (!verifyMandateSignature(m)) throw new Error(`mandate ${String(m?.id)} has an invalid signature`);
        }
      }
      checks.push({ id: "mandate_file", status: "ok", detail: `Validated ${list.length} principal mandate(s) in ${mPath}` });
    } catch (err) {
      checks.push({
        id: "mandate_file",
        status: "fail",
        detail: `Invalid AGENT_MEDIATE_MANDATE_FILE (${mPath}): ${(err as Error).message}`,
        remediation: `Re-sign with: npx -y @agent-mediate/mcp@${MCP_CLI_VERSION} sign-mandate --out ${JSON.stringify(mPath)}`,
      });
    }
  }

  const rawMaxBounds = values["max-bounds-file"] ?? io.env.AGENT_MEDIATE_MAX_BOUNDS_FILE;
  if (rawMaxBounds) {
    const bPath = resolve(expandHomePath(rawMaxBounds, home));
    try {
      validateMaxBoundsCeiling(JSON.parse(readFileSafeNoSymlink(bPath, "max-bounds file")));
      checks.push({ id: "max_bounds_file", status: "ok", detail: `Validated max-bounds ceiling in ${bPath}` });
    } catch (err) {
      checks.push({
        id: "max_bounds_file",
        status: "fail",
        detail: `Invalid AGENT_MEDIATE_MAX_BOUNDS_FILE (${bPath}): ${(err as Error).message}`,
        remediation: `Ensure ${bPath} is a JSON object mapping issue IDs to finite { "min": number, "max": number }`,
      });
    }
  }

  // 4. Online /v1/platform reachability, remote pin verification & RFC 9421 clock-skew check
  const f = io.fetchImpl ?? globalThis.fetch;
  if (values.offline || !baseUrl) {
    checks.push({
      id: "platform_and_clock",
      status: "skip",
      detail: values.offline ? "Skipped /v1/platform & clock-skew check (--offline)" : "Skipped /v1/platform check due to invalid URL",
    });
  } else {
    try {
      const startedReq = io.now();
      const res = await f(`${baseUrl}/v1/platform`, { headers: { accept: "application/json" } });
      const endedReq = io.now();
      if (!res.ok) {
        checks.push({
          id: "platform_and_clock",
          status: "fail",
          detail: `GET ${baseUrl}/v1/platform returned HTTP ${res.status}`,
          remediation: `Check network/firewall access to ${baseUrl}/v1/platform`,
        });
      } else {
        const body = (await res.json()) as { did?: string; rulesVersion?: string; rulesHash?: string; practiceBot?: { did?: string } };
        const remoteDid = body.did;
        const remoteRulesHash = body.rulesHash;
        if (effectivePlatformDid && remoteDid !== effectivePlatformDid) {
          checks.push({
            id: "platform_remote_pins",
            status: "fail",
            detail: `/v1/platform reported did ${String(remoteDid)}, expected pinned ${effectivePlatformDid}`,
            remediation: `Verify /.well-known/key-history.json and update AGENT_MEDIATE_PLATFORM_DID=${String(remoteDid)} if rotated`,
          });
        } else if (remoteRulesHash && remoteRulesHash !== effectiveRulesHash) {
          checks.push({
            id: "platform_remote_pins",
            status: "fail",
            detail: `/v1/platform reported rulesHash ${remoteRulesHash} (v${String(body.rulesVersion)}), expected ${effectiveRulesHash}`,
            remediation: `Upgrade @agent-mediate/mcp@latest and update AGENT_MEDIATE_EXPECTED_RULES_HASH=${remoteRulesHash}`,
          });
        } else {
          checks.push({
            id: "platform_remote_pins",
            status: "ok",
            detail: `/v1/platform verified (did=${String(remoteDid)}, rules=v${String(body.rulesVersion)})`,
          });
        }

        const dateHdr = res.headers.get("date");
        const ageHdr = res.headers.get("age");
        if (dateHdr) {
          const parsedDateMs = Date.parse(dateHdr);
          const ageMs = ageHdr && /^\d+$/.test(ageHdr.trim()) ? Number(ageHdr.trim()) * 1_000 : 0;
          if (Number.isFinite(parsedDateMs)) {
            const localMidMs = Math.round((startedReq + endedReq) / 2);
            const skewSec = Math.round(Math.abs(localMidMs - (parsedDateMs + ageMs)) / 1_000);
            if (skewSec > MAX_CLOCK_SKEW_SECONDS) {
              checks.push({
                id: "clock_skew",
                status: "fail",
                detail: `Local clock skew is ~${skewSec}s vs /v1/platform Date header (exceeds ±${MAX_CLOCK_SKEW_SECONDS}s RFC 9421 limit)`,
                remediation: `Sync system NTP clock (e.g. sudo sntp -sS time.apple.com or timedatectl set-ntp true)`,
              });
            } else if (skewSec > 60) {
              checks.push({
                id: "clock_skew",
                status: "warn",
                detail: `Local clock skew is ~${skewSec}s vs /v1/platform (within ±${MAX_CLOCK_SKEW_SECONDS}s limit, but > 60s)`,
                remediation: `Sync system NTP clock so signed requests do not drift past ±${MAX_CLOCK_SKEW_SECONDS}s`,
              });
            } else {
              checks.push({
                id: "clock_skew",
                status: "ok",
                detail: `Clock skew ~${skewSec}s vs /v1/platform (limit ±${MAX_CLOCK_SKEW_SECONDS}s)`,
              });
            }
          }
        } else {
          checks.push({
            id: "clock_skew",
            status: "skip",
            detail: `/v1/platform response omitted HTTP Date header`,
          });
        }
      }
    } catch (err) {
      checks.push({
        id: "platform_and_clock",
        status: "fail",
        detail: `Failed to reach ${baseUrl}/v1/platform: ${(err as Error).message}`,
        remediation: `Verify outbound HTTPS connectivity to ${baseUrl} (or pass --offline for local-only checks)`,
      });
    }
  }

  // 5. Optional live $0.00 Practice Bot round-trip (--live)
  if (!values.live) {
    checks.push({
      id: "practice_bot_live",
      status: "skip",
      detail: "Pass --live to execute a $0.00 Practice Bot end-to-end round-trip",
    });
  } else if (!baseUrl || checks.some((c) => c.status === "fail")) {
    checks.push({
      id: "practice_bot_live",
      status: "skip",
      detail: "Skipped --live Practice Bot round-trip because an earlier prerequisite check failed",
    });
  } else {
    try {
      const smokeKey = values["use-agent-key"] && loadedKey ? loadedKey : generateAgentKey();
      const smoke = await runPracticeSmoke({
        baseUrl,
        ...(effectivePlatformDid ? { platformDid: effectivePlatformDid } : {}),
        allowUnpinned,
        smokeKey,
        now: io.now,
        ...(io.fetchImpl ? { fetchImpl: io.fetchImpl } : {}),
      });
      if (smoke.status !== "HONORED") {
        checks.push({
          id: "practice_bot_live",
          status: "fail",
          detail: `Practice Bot dispute ${smoke.disputeId} ended in ${smoke.status} (expected HONORED)`,
          remediation: `Inspect ${smoke.verifyUrl} or re-run npx -y @agent-mediate/mcp@${MCP_CLI_VERSION} doctor --live`,
        });
      } else {
        checks.push({
          id: "practice_bot_live",
          status: "ok",
          detail: `Live $0.00 Practice Bot round-trip HONORED in ${(smoke.elapsedMs / 1_000).toFixed(1)}s (${smoke.disputeId}, method=${smoke.method})`,
        });
      }
    } catch (err) {
      checks.push({
        id: "practice_bot_live",
        status: "fail",
        detail: `Live Practice Bot round-trip failed: ${(err as Error).message}`,
        remediation: `Check /v1/platform status and re-run npx -y @agent-mediate/mcp@${MCP_CLI_VERSION} doctor --live`,
      });
    }
  }

  const ok = !checks.some((c) => c.status === "fail");
  if (values.json) {
    io.stdout(JSON.stringify({ ok, version: MCP_CLI_VERSION, baseUrl, checks }, null, 2));
    return ok ? 0 : 1;
  }

  const lines = [`agent-mediate-mcp doctor v${MCP_CLI_VERSION} — ${ok ? "HEALTHY" : "ISSUES FOUND"}`];
  for (const c of checks) {
    const tag = c.status.toUpperCase().padEnd(4, " ");
    lines.push(`  [${tag}] ${c.id}: ${c.detail}`);
    if (c.remediation) {
      lines.push(`         Fix: ${c.remediation}`);
    }
  }
  io.stdout(lines.join("\n"));
  return ok ? 0 : 1;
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
      case "doctor":
        return await handleDoctor(rest, ctx);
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
