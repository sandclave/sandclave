// Sandclave TypeScript Scripting API (Prelude v2: QuickJS-NG Loops & Safety Filters)
//
// Runtime rules:
// - Every loop or support chunk must start with `// af-prelude-version: 2`.
// - TypeScript types are stripped in Go before QuickJS-NG compilation.
// - Global namespaces below are injected and frozen read-only at session start.
// - Blocking ops yield to Go worker pools and park the session goroutine;
//   inline ops run fast on the actor goroutine; pure JS helpers do not yield.
// - Capability-gated ops throw an Error when the agent profile lacks the
//   required capability.

// ---- Shared Primitives -------------------------------------------------------

export interface AuthRef {
  service: string;
}

export interface MediaPart {
  type: "text" | "image" | "audio" | "video" | "file" | string;
  text?: string;
  mime?: string;
  handle?: string;
  url?: string;
  data?: string;
  name?: string;
  size?: number;
  [key: string]: unknown;
}

export interface ScratchSaveInfo {
  name: string;
  handle: string;
  size: number;
  truncated?: boolean;
}

export interface HTTPRequest {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: string;
  /** JSON object body; takes precedence over `body` and sets Content-Type: application/json. */
  json?: Record<string, unknown>;
  /** Host-injected stored credential service name (never exposed to scripts). */
  auth?: AuthRef;
  /** Request timeout in seconds (default 30, max 120). */
  timeout?: number;
  /** Save response body to a session scratch file of this name. */
  save_to?: string;
  /** Durable idempotency key for side-effecting HTTP calls. */
  idempotency_key?: string;
}

export interface HTTPResponse {
  ok: boolean;
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated?: boolean;
  saved?: ScratchSaveInfo;
  save_error?: string;
}

// ---- Safety Script Filters ---------------------------------------------------
// Note: Safety script filters execute in a bare pure-ES QuickJS-NG VM WITHOUT
// the Sandclave prelude (`session`, `llm`, `http`, `log`, `json`, etc. do not
// exist inside safety scripts).

export interface SafetyIngressInput {
  message: string;
  source: "channel" | "agent" | "scheduler" | "system" | string;
  session_id: string;
  annotations: Record<string, string>;
}

export interface SafetyIngressResult {
  text?: string;
  drop?: boolean;
  /** Defaults to `drop` when omitted (`{ drop: true }` implies `skip: true`). */
  skip?: boolean;
  refusal?: string;
  reason?: string;
  /** Override the model used for this turn (e.g. "strong-model"). */
  redirect?: string;
  model?: string;
  directive?: string;
  directives?: string[];
  annotations?: Record<string, string | number | boolean>;
}

export interface SafetyEgressInput {
  text: string;
  source: string;
  session_id: string;
  annotations: Record<string, string>;
}

export interface SafetyEgressResult {
  text?: string;
  drop?: boolean;
  fallback?: string;
  reason?: string;
  annotations?: Record<string, string | number | boolean>;
}

export type SafetyIngressHook = (
  input: SafetyIngressInput,
) => SafetyIngressResult | null | undefined | void;

export type SafetyEgressHook = (
  input: SafetyEgressInput,
) => SafetyEgressResult | null | undefined | void;

// ---- Session, Messages & LLM Contracts ---------------------------------------

export interface Provenance {
  kind: "channel" | "agent" | "scheduler" | "system" | "timer" | "shell" | "studio" | string;
  principal: string;
  parent?: string;
  user_uuid?: string;
  membership_uuid?: string;
  request_id?: string;
  [key: string]: unknown;
}

export interface Message {
  id: string;
  type: "user" | "timer" | "agent" | "shell.result" | "cron" | "confirm.decision" | "boot" | "system" | string;
  from: string;
  to?: string;
  text?: string;
  channel?: string;
  reply_to?: string;
  origin_owner?: string;
  payload?: Record<string, unknown>;
  attachments?: MediaPart[];
  provenance?: Provenance;
  ts?: number;
}

/** Narrowed inbound user-text message shape for opt-in type guards. */
export type UserTextMessage = Message & {
  type: "user";
  text: string;
};

/** Narrowed inbound agent-request message shape (`msg.provenance.request_id` is required for `agent.reply`). */
export type AgentRequestMessage = Message & {
  type: "agent";
  provenance: Provenance & { kind: "agent"; request_id: string };
  payload: Record<string, unknown>;
};

/** Narrowed inbound background-shell completion event (`msg.payload` is a `SandboxJob`). */
export type ShellResultMessage = Message & {
  type: "shell.result";
  payload: SandboxJob;
};

export interface SessionSendOpts {
  attachments?: MediaPart[];
}

export interface ChatMessage {
  role: "system" | "developer" | "user" | "assistant" | "tool";
  content?: string;
  parts?: MediaPart[];
  tool_calls?: ToolCallSpec[];
  tool_call_id?: string;
  tool_result?: unknown;
  thinking_blocks?: Array<Record<string, unknown>>;
}

export interface ToolCallSpec {
  id?: string;
  name: string;
  args?: Record<string, unknown>;
  arguments?: string;
}

export interface Usage {
  input: number;
  output: number;
  cached?: number;
  cache_write?: number;
  reasoning?: number;
}

export interface ChatResponse {
  text: string;
  thinking: string;
  thinking_blocks?: Array<Record<string, unknown>> | null;
  tool_calls?: ToolCallSpec[] | null;
  finish_reason: "stop" | "length" | "tool_calls" | "content_filter" | string;
  usage: Usage;
  media?: MediaPart[];
}

export interface ReplySpec {
  text?: string;
  tool_calls?: ToolCallSpec[];
  finish_reason?: "stop" | "length" | "tool_calls" | "content_filter" | string;
  usage?: Usage;
  reasoning?: string;
  /** Alias for `reasoning` (lets `session.reply(llm.forward())` pass directly). */
  thinking?: string;
}

/** Raw frame yielded by internal `llm.stream.next` op (prefer `llm.stream()` which yields `string` deltas). */
export interface StreamEvent {
  delta?: string;
  done?: boolean;
  usage?: Usage;
  tool_calls?: ToolCallSpec[];
  thinking?: string;
  thinking_blocks?: Array<Record<string, unknown>>;
  finish_reason?: string;
  error?: string;
  media?: MediaPart[];
}

export type LLMStream = IterableIterator<string> & {
  close(): void;
};

export interface ToolSpec {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface FlatToolSpec {
  name: string;
  description?: string;
  parameters?: Record<string, unknown>;
}

export type LLMToolSpec = ToolSpec | FlatToolSpec;

export interface ToolDefSpec {
  name: string;
  description?: string;
  /** JSON Schema for parameters (note: `tool.def` uses `params`, whereas `ToolSpec` / `llm.chat` use `parameters`). */
  params?: Record<string, unknown>;
  handler(args: Record<string, unknown>): unknown;
}

/** Dynamic tool factory evaluated per turn inside `tools.list()` (or lazily on `tools.run()`). Return `null`/`undefined` to omit. */
export type ToolDefFactory = (info: AgentInfo) => ToolDefSpec | ToolDefSpec[] | null | undefined;

// Generated by go generate ./internal/standardtools
export type StandardToolName =
  | "agents.list"
  | "agents.request"
  | "agents.send"
  | "agents.spawn"
  | "browser.click"
  | "browser.close"
  | "browser.content"
  | "browser.fill"
  | "browser.goto"
  | "browser.open"
  | "browser.press"
  | "browser.screenshot"
  | "browser.type"
  | "browser.wait_for"
  | "files.checkout"
  | "files.commit"
  | "files.delete"
  | "files.grep"
  | "files.list"
  | "files.meta"
  | "files.patch"
  | "files.projects"
  | "files.put"
  | "files.read"
  | "files.scratch.grep"
  | "files.scratch.list"
  | "files.scratch.meta"
  | "files.scratch.patch"
  | "files.scratch.put"
  | "files.scratch.read"
  | "http.get"
  | "memory.recall"
  | "memory.turns.messages"
  | "memory.turns.recent"
  | "memory.turns.search"
  | "memory.write"
  | "scheduler.after"
  | "scheduler.cancel"
  | "scheduler.cron"
  | "scheduler.every"
  | "search.engines"
  | "search.web"
  | "shell.cancel"
  | "shell.exec"
  | "shell.packages"
  | "shell.start"
  | "shell.status";
export type StandardToolGroup =
  | "agents"
  | "browser"
  | "files"
  | "files.scratch"
  | "http"
  | "memory"
  | "preset.coding"
  | "preset.data_analysis"
  | "preset.document_editor"
  | "preset.readonly"
  | "preset.research"
  | "scheduler"
  | "search"
  | "shell";
// End standard tool names

export interface StandardToolOptions {
  only?: string[];
  exclude?: string[];
  description?: string;
  defaults?: Record<string, unknown>;
  fixed?: Record<string, unknown>;
  requireRevision?: boolean;
  timeout?: number;
}

export interface StandardToolDefinition extends ToolDefSpec {
  capability: string;
  group: string;
  effect: "read" | "write" | "execute" | "delete";
  params: Record<string, unknown>;
}

export interface ToolRunOpts {
  /** Durable idempotency key for side-effecting tool calls. */
  idempotency_key?: string;
}

export type LLMThinkingLevel = "off" | "low" | "medium" | "high" | "xhigh" | "max";

export type LLMToolChoice =
  | "auto"
  | "none"
  | "required"
  | `function:${string}`
  | { name: string }
  | { type?: "function"; function: { name: string } };

export type LLMResponseFormat =
  | { type: "text" }
  | { type: "json_object" }
  | {
      type: "json_schema";
      json_schema: {
        name: string;
        description?: string;
        schema?: Record<string, unknown>;
        strict?: boolean;
      };
    }
  | {
      type: "json_schema";
      name: string;
      description?: string;
      schema?: Record<string, unknown>;
      strict?: boolean;
    };

export interface LLMChatOpts {
  model?: string;
  temperature?: number;
  max_tokens?: number;
  top_p?: number;
  stop?: string | string[];
  seed?: number;
  tools?: LLMToolSpec[];
  tool_choice?: LLMToolChoice;
  parallel_tool_calls?: boolean;
  response_format?: LLMResponseFormat;
  thinking?: LLMThinkingLevel;
}

export interface LLMForwardParams {
  temperature?: number;
  max_tokens?: number;
  top_p?: number;
  stop?: string | string[];
  seed?: number;
  response_format?: LLMResponseFormat;
  parallel_tool_calls?: boolean;
  tool_choice?: LLMToolChoice;
  thinking?: LLMThinkingLevel;
}

export interface LLMForwardOpts {
  model?: string;
  messages?: ChatMessage[];
  prepend?: ChatMessage[];
  append?: ChatMessage[];
  tools?: LLMToolSpec[];
  max_tokens_cap?: number;
  /** Sampling parameters for `llm.forward` MUST be nested under `params`. */
  params?: LLMForwardParams;
}

export interface LLMEmbedOpts {
  model?: string;
  task?: "retrieval.query" | "retrieval.passage" | "text-matching" | "clustering" | "classification" | string;
  dimensions?: number;
  merged?: boolean;
}

export interface LLMEmbedResult {
  vectors: number[][];
  usage: Usage;
}

export interface LLMRerankOpts {
  model?: string;
  top_n?: number;
}

export interface LLMRerankItem {
  index: number;
  score: number;
}

export interface LLMRerankResult {
  results: LLMRerankItem[];
}

export interface LLMDecideOpts {
  model?: string;
}

export interface DecisionQuestion {
  type?: "boolean" | "bool" | "noul" | "predicate" | "choice" | "score";
  instructions: string;
  criteria?: Record<string, string> | Array<string | { label?: string; description?: string }>;
  choices?: Array<string | { value: string; description?: string }>;
  levels?: Array<string | { label?: string; description?: string }>;
}

export interface DecisionAnswer {
  name: string;
  type: "boolean" | "choice" | "score";
  value?: boolean;
  probability?: number;
  choice?: string;
  score?: number;
  legend?: string[];
  probabilities?: Record<string, number>;
  confidence?: number;
}

export interface DecisionResponse {
  model: string;
  answers: Record<string, DecisionAnswer>;
  usage: Usage;
}

export interface OpenAIRequestParams {
  temperature?: number;
  top_p?: number;
  max_tokens?: number;
  stop?: string[];
  seed?: number;
  response_format?: Record<string, unknown>;
  parallel_tool_calls?: boolean;
}

/** Untrusted client routing hints. Use channel authentication for identity. */
export interface ChatClient {
  name: "openai" | "anthropic" | "opencode" | "zcode" | "claude-code";
  protocol: "chat.completions" | "messages";
  purpose: "main" | "subagent" | "workflow" | "auxiliary" | "compaction";
  sessionId?: string;
  agentId?: string;
}

export interface ChatRequest extends OpenAIRequest {
  client: ChatClient;
}

export interface OpenAIRequest {
  model: string;
  stream: boolean;
  messages: ChatMessage[];
  params: OpenAIRequestParams;
  tools?: FlatToolSpec[];
  tool_choice?: string;
  user?: string;
  metadata?: Record<string, unknown>;
}

// ---- Sandbox Shell, SSH, Files & Store ---------------------------------------

export interface WorkspaceSkip {
  path: string;
  reason: string;
}

export interface ShellJobOpts {
  project?: string;
  environment?: string;
  workdir?: string;
  env?: Record<string, string>;
  packages?: string[];
  /** Timeout in seconds. */
  timeout?: number;
}

export interface ShellPackagesOpts {
  action?: "list" | "add" | "remove" | "set" | "clear" | "install" | "uninstall" | "replace";
  packages?: string[];
  project?: string;
  verify?: boolean;
  translate_apt?: boolean;
}

export interface ShellPackagesResult {
  ok: boolean;
  action: string;
  project: string;
  manifest_path: string;
  packages: string[];
  profile_packages?: string[];
  environment_packages?: string[];
  effective_packages: string[];
  added?: string[];
  removed?: string[];
  translated?: Record<string, string[]>;
  apt_hints?: Record<string, string[]>;
  verified: boolean;
}

/**
 * Synchronous shell command result returned by `shell.run()`.
 * Note: `ok: true` indicates transport/RPC success, NOT `exit_code === 0` or `!timed_out` — always check `exit_code`, `timed_out`, and `conflicts`.
 */
export interface ExecResult {
  /** Transport/RPC success flag (always `true` even when `exit_code !== 0` or `timed_out` is `true`). */
  ok: boolean;
  stdout: string;
  stderr: string;
  exit_code: number;
  duration_ms: number;
  timed_out: boolean;
  truncated: boolean;
  project: string;
  environment: string;
  changed?: string[];
  deleted?: string[];
  conflicts?: string[];
  skipped?: WorkspaceSkip[];
}

/**
 * Background shell job state returned by `shell.start()`, `shell.status()`, `shell.cancel()`, and `shell.result` inbox payloads.
 * Note: `ok: true` indicates transport/RPC success, NOT job success — always check `state`, `exit_code`, `timed_out`, `error`, and `conflicts`.
 */
export interface SandboxJob {
  /** Transport/RPC success flag (always `true` even when `state` is `"failed"` or `"cancelled"` or `exit_code !== 0`). */
  ok: boolean;
  id: string;
  state: "running" | "finished" | "failed" | "cancelled" | string;
  project: string;
  command: string;
  started_at: number;
  ended_at?: number;
  stdout: string;
  stderr: string;
  exit_code: number;
  timed_out: boolean;
  truncated: boolean;
  duration_ms: number;
  error?: string;
  changed?: string[];
  deleted?: string[];
  conflicts?: string[];
  skipped?: WorkspaceSkip[];
}

export interface SSHSpawnOpts {
  host?: string;
  user?: string;
  password?: string;
  /** Host-only (configured in profiles.ssh); non-empty script values are rejected by the runtime. */
  key_file?: string;
  workdir?: string;
  env?: Record<string, string>;
  project?: string;
  ref?: string;
  volumes?: string[];
  scratch_mount?: string;
  shell_opts?: Record<string, unknown>;
}

/** 1 = running, 3 = destroyed (0 and 2 reserved). */
export type SSHHandleState = 0 | 1 | 2 | 3;

export interface SSHHandle {
  id: string;
  provider: string;
  state: SSHHandleState;
}

export interface SSHExecOpts {
  /** Timeout in seconds. */
  timeout?: number;
}

export interface SSHExecResult {
  stdout: string;
  stderr: string;
  exit_code: number;
  duration_ms: number;
}

export interface SSHReadResult {
  ok: boolean;
  path: string;
  content: string;
}

export interface FileEntry {
  path: string;
  size: number;
  mime?: string;
  handle: string;
  ts: number;
  revision: number;
  exec?: boolean;
  scope?: string;
  [key: string]: unknown;
}

export interface FileCommit {
  id: string;
  parent?: string;
  ts: number;
  message: string;
  tree: Record<string, string>;
  sizes?: Record<string, number>;
  exec?: Record<string, boolean>;
}

export interface FileManifest {
  commit: FileCommit;
  files: FileEntry[];
}

export type FilePutContent =
  | string
  | { data: string; mime?: string }
  | { handle: string; mime?: string };

export interface FilePutOpts {
  mime?: string;
}

export interface FileEntryResult {
  ok: boolean;
  entry: FileEntry;
}

export interface FileListResult {
  ok: boolean;
  entries: FileEntry[];
}

export interface FileCommitOpts {
  ref?: string;
  message?: string;
}

export interface FileCommitResult {
  ok: boolean;
  commit: FileCommit;
}

export interface FileCheckoutResult {
  ok: boolean;
  manifest: FileManifest;
}

export interface FileReadOpts {
  start_line?: number;
  end_line?: number;
  limit?: number;
  max_bytes?: number;
}

export interface FileReadResult {
  ok: boolean;
  entry: FileEntry;
  content: string;
  total_lines: number;
  start_line: number;
  end_line: number;
  truncated: boolean;
}

export interface FileGrepOpts {
  prefix?: string;
  regex?: boolean;
  ignore_case?: boolean;
  max_matches?: number;
  context_lines?: number;
}

export interface FileGrepMatch {
  path: string;
  line: number;
  column: number;
  text: string;
  before?: string[];
  after?: string[];
}

export interface FileGrepResult {
  ok: boolean;
  matches: FileGrepMatch[];
  files_scanned: number;
  files_matched: number;
  truncated: boolean;
  skipped_binary: number;
  skipped_large: number;
}

export interface FilePatchEdit {
  old_text: string;
  new_text: string;
  replace_all?: boolean;
}

export interface FilePatchOpts {
  expected_revision?: number;
}

export type FilePatchInput =
  | (FilePatchEdit & FilePatchOpts)
  | FilePatchEdit[]
  | { edits: FilePatchEdit[]; expected_revision?: number };

export interface FilePatchResult {
  ok: boolean;
  entry: FileEntry;
  replacements: number;
  previous_revision: number;
}

// ---- Memory, Store, Agent, User & Runtime ------------------------------------

export interface StorePutOpts {
  /** Time-to-live in whole seconds (0 = no expiry). */
  ttl?: number;
  vector?: number[];
}

export type StoreGetResult<T = unknown> =
  | { found: true; value: T }
  | { found: false; value: null };

export interface StoreQuery {
  kind?: "all" | "prefix" | "text" | "vector" | "time_range" | string;
  prefix?: string;
  text?: string;
  vector?: number[];
  /** Maximum results when `> 0` across `all`, `prefix`, `time_range`, `text`, and `vector` queries. */
  k?: number;
  /** RFC 3339 lower bound for `time_range` queries. */
  from?: string;
  /** RFC 3339 upper bound for `time_range` queries. */
  to?: string;
  /** Maintenance / unscoped store filter. */
  scopes?: string[];
  [key: string]: unknown;
}

export interface StoreRecord {
  key: string;
  value: unknown;
  meta?: Record<string, unknown>;
}

export interface StoreQueryResult {
  records: StoreRecord[] | null;
}

export interface MemoryRouteTarget {
  store: string;
  key: string;
  value: unknown;
  ttl?: number;
}

export interface TurnRecord {
  type: "turn";
  /** Unique turn ID (auto-generated if omitted). */
  id: string;
  /** Unix epoch milliseconds. */
  ts: number;
  /** Canonical LLM-ready messages for this turn (user, tool exchanges, and assistant reply). */
  messages: ChatMessage[];
  /** Plain-text summary used for full-text search, embeddings, and reranking. */
  text: string;
  /** Optional partition key (e.g. group chat ID or topic) for shared-scope stores. */
  thread?: string;
  /** Optional inbound channel identifier. */
  channel?: string;
  /** Optional sender identifier. */
  from?: string;
  /** Optional caller metadata. */
  meta?: Record<string, unknown>;
}

export interface TurnWriteInput {
  type: "turn";
  /** Optional turn ID (auto-generated if omitted). */
  id?: string;
  /** Optional Unix epoch milliseconds (defaults to `Date.now()`). */
  ts?: number;
  /** Required canonical chat messages for this turn. */
  messages: ChatMessage[];
  /** Optional search/embedding summary; auto-derived from `messages` when omitted. */
  text?: string;
  /** Optional partition key (e.g. group chat ID or topic) for shared-scope stores. */
  thread?: string;
  /** Optional inbound channel identifier. */
  channel?: string;
  /** Optional sender identifier. */
  from?: string;
  /** Optional caller metadata. */
  meta?: Record<string, unknown>;
  /** Transient per-write TTL override in seconds (not stored inside `TurnRecord`). */
  ttl?: number;
  /** Transient multimodal parts embedded alongside `text` when auto-embedding is enabled. */
  attachments?: MediaPart[];
}

export interface FactWriteInput {
  type: "fact";
  key?: string;
  id?: string;
  text?: string;
  ts?: string | number;
  ttl?: number;
  attachments?: MediaPart[];
  [key: string]: unknown;
}

export interface TargetWriteInput {
  type?: string;
  targets: MemoryRouteTarget[];
  attachments?: MediaPart[];
  [key: string]: unknown;
}

export type MemoryRecord = TurnWriteInput | FactWriteInput | TargetWriteInput;

export interface TurnWriteOpts {
  /** Keep `thinking_blocks` in stored messages (default `false`). */
  keep_thinking?: boolean;
  /** Tool exchange handling on write: `"truncate"` (default), `"full"`, or `"omit"`. */
  tools?: "truncate" | "full" | "omit";
  /** Maximum characters per tool result/content when `tools === "truncate"` (default `4000`). */
  max_tool_chars?: number;
  /** Strip inline base64 `parts[].data` before storing (default `true`). */
  strip_inline_media?: boolean;
}

export interface TurnRecentOpts {
  /** Logical store name (default `"dialogue"`). */
  store?: string;
  /** Optional thread partition key matching `TurnRecord.thread`. */
  thread?: string;
  /** Maximum recent turns to load (default `20`). */
  limit?: number;
}

export interface TurnMessagesOpts extends TurnRecentOpts {
  /** Include `assistant.tool_calls` and `role: "tool"` messages (default `true`). */
  include_tools?: boolean;
  /** Keep non-text `parts` descriptors on recalled turns (default `false`). */
  include_media?: boolean;
}

export interface TurnSearchOpts {
  /** Logical store name (default `"dialogue"`). */
  store?: string;
  /** Optional thread partition key matching `TurnRecord.thread`. */
  thread?: string;
  /** Maximum hits to return (default `6`). */
  k?: number;
  /** Optional embedding model override for `plugin:semantic`. */
  model?: string;
  /** Optional rerank model override for `plugin:semantic`. */
  rerank_model?: string;
}

export interface TurnFlattenOpts {
  /** Include `assistant.tool_calls` and `role: "tool"` messages (default `true`). */
  include_tools?: boolean;
  /** Keep non-text `parts` descriptors on recalled turns (default `false`). */
  include_media?: boolean;
  /** Ordering of input turns before flattening: `"preserve"` (default) or `"chronological"`. */
  sort?: "preserve" | "chronological";
}

export interface TurnHit {
  key: string;
  turn: TurnRecord;
  score?: number;
  meta?: Record<string, unknown>;
}

export interface MemoryRecallQuery {
  store?: string;
  kind?: "all" | "prefix" | "text" | "time_range" | "time" | string;
  prefix?: string;
  text?: string;
  q?: string;
  k?: number;
  limit?: number;
  from?: string;
  to?: string;
  [key: string]: unknown;
}

export interface MemoryRecallOpts {
  model?: string;
  rerank_model?: string;
  [key: string]: unknown;
}

export interface AgentMemoryStoreInfo {
  backend: string;
  table: string;
  features: string[] | null;
  locality: "deployment" | "region" | "instance" | string;
}

export interface AgentMemoryInfo {
  stores?: Record<string, AgentMemoryStoreInfo>;
  write?: string[] | null;
  recall?: string;
  embed_model?: string;
  rerank_model?: string;
  oversample?: number;
}

export interface AgentShellInfo {
  provider?: string;
  environment?: string;
  project?: string;
  workdir?: string;
  network?: string;
  /** Effective default command timeout in seconds (profile timeout or deployment default, capped by `max_timeout`). */
  timeout?: number;
  /** Effective maximum synchronous command timeout in seconds (deployment + active tenant guardrail). */
  max_timeout?: number;
  /** Effective maximum background job timeout in seconds (deployment + active tenant guardrail). */
  background_max_timeout?: number;
  ignore?: string[];
  memory_bytes?: number;
  cpu_limit?: number;
  pids?: number;
  tmp_bytes?: number;
  output_bytes?: number;
  allowed_environments?: string[];
  labels?: string[];
  packages?: string[];
  env?: Record<string, string>;
  [key: string]: unknown;
}

export interface AgentInfo {
  name: string;
  session_id: string;
  address: string;
  model: string;
  agent_model?: string;
  instructions: string;
  instructions_append?: string;
  history_budget: number;
  memory: AgentMemoryInfo;
  shell: AgentShellInfo | null;
  ssh: Record<string, unknown> | null;
  skills: string[] | null;
  capabilities: string[] | null;
  [key: string]: unknown;
}

export interface AgentConfig {
  name: string;
  model: string;
  instructions_path: string;
  instructions_prompt?: string;
  prompts: Record<string, string>;
  extras: Record<string, unknown>;
  goal?: unknown;
}

export interface AgentSummary {
  session_id: string;
  agent: string;
  parent_id?: string;
}

export interface AgentSpawnResult {
  address: string;
  session_id: string;
  agent: string;
}

export interface SchedulerTimerRef {
  id: string;
}

export interface UserIdentity {
  channel: string;
  username?: string;
  name?: string;
}

export interface UserProfile {
  id: string;
  display_name?: string;
  identities: UserIdentity[];
}

export type UserCurrent =
  | { registered: false }
  | ({ registered: true } & UserProfile);

/** @deprecated Prefer `UserCurrent` (identical type). */
export type UserInfo = UserCurrent;

export interface UserUsageDetails {
  registered: true;
  input: number;
  output: number;
  cached: number;
  reasoning: number;
  calls: number;
  failed: number;
  billable: number;
  used?: number;
  in_flight?: number;
  limit?: number;
  unlimited?: boolean;
  remaining?: number;
}

export type UserUsage = { registered: false } | UserUsageDetails;

export interface UserHasCredentialResult {
  service: string;
  present: boolean;
}

export interface TriggerSpec {
  name: string;
  kind: "event" | "cron" | "every" | "unknown";
  run_on_boot: boolean;
  target: { profile: string };
  payload: Record<string, unknown> | null;
  event?: { channel: string; match: string };
  cron?: string;
  every?: string;
}

export interface RuntimeTriggersResult {
  ok: boolean;
  triggers: TriggerSpec[];
}

export interface CredentialResult {
  ok: boolean;
  name: string;
  value: string;
}

export interface MailImapFetchOpts {
  host: string;
  port?: number;
  user: string;
  mailbox?: string;
  unseen?: boolean;
  limit?: number;
  auth: AuthRef;
}

export interface MailImapMessage {
  seq: number;
  uid: number;
  flags: string[] | null;
  subject?: string;
  from?: string;
  to?: string[];
  /** RFC 3339 timestamp string. */
  date?: string;
  /** Raw RFC 822 message body (truncated at 256 KiB). */
  body?: string;
}

export interface MailImapFetchResult {
  ok: boolean;
  mailbox: string;
  count: number;
  messages: MailImapMessage[];
}

export interface MailSmtpSendOpts {
  host: string;
  port?: number;
  user: string;
  from: string;
  to: string[];
  subject?: string;
  text_body?: string;
  body?: string;
  auth: AuthRef;
}

export interface MailSmtpSendResult {
  ok: boolean;
  /** Number of recipients accepted. */
  sent: number;
}

// ---- Search, Browser & OS ----------------------------------------------------

export interface SearchWebOpts {
  engine?: string;
  count?: number;
  time_range?: "OneDay" | "OneWeek" | "OneMonth" | "OneYear" | `${string}..${string}` | string;
}

export interface SearchWebResult {
  title: string;
  url?: string;
  site?: string;
  summary?: string;
  snippet?: string;
  content?: string;
  published?: string;
  score?: number;
  engine?: string;
}

export interface SearchWebResponse {
  ok: boolean;
  query: string;
  engine: string;
  count: number;
  results: SearchWebResult[];
  time_cost_ms: number;
}

export interface SearchEnginesResult {
  engines: string[];
  default: string;
}

export interface BrowserOpenOpts {
  url?: string;
  wait_until?: "load" | "domcontentloaded" | "networkidle" | "commit" | string;
  timeout_ms?: number;
  user_agent?: string;
  viewport_width?: number;
  viewport_height?: number;
}

export interface BrowserPageInfo {
  ok: boolean;
  handle: string;
  id: string;
  url?: string;
  title?: string;
  status?: number;
}

export interface BrowserGotoOpts {
  wait_until?: "load" | "domcontentloaded" | "networkidle" | "commit" | string;
  timeout_ms?: number;
}

export interface BrowserGotoResult {
  ok: boolean;
  url: string;
  title?: string;
  status?: number;
}

export interface BrowserClickOpts {
  button?: "left" | "right" | "middle" | string;
  click_count?: number;
  timeout_ms?: number;
}

export interface BrowserTypeOpts {
  delay_ms?: number;
  timeout_ms?: number;
}

export interface BrowserActionOpts {
  timeout_ms?: number;
}

export interface BrowserWaitOpts {
  state?: "visible" | "hidden" | "attached" | "detached" | string;
  timeout_ms?: number;
}

export interface BrowserContentOpts {
  mode?: "text" | "html" | "markdown" | "links";
  max_chars?: number;
  /** Ignored when `mode` is `"links"`. */
  save_to?: string;
}

export interface BrowserLink {
  text: string;
  href: string;
}

export interface BrowserContentResult {
  ok: boolean;
  url: string;
  title?: string;
  mode: string;
  text?: string;
  html?: string;
  markdown?: string;
  links?: BrowserLink[] | null;
  count?: number;
  chars?: number;
  truncated?: boolean;
  saved?: ScratchSaveInfo;
  save_error?: string;
}

export interface BrowserScreenshotOpts {
  full_page?: boolean;
  format?: "png" | "jpeg";
  /** Overrides default auto-save name in session scratch when `files` is enabled. */
  save_to?: string;
  base64?: boolean;
  timeout_ms?: number;
}

export interface BrowserScreenshotResult {
  ok: boolean;
  url: string;
  format: string;
  mime: string;
  size: number;
  handle?: string;
  path?: string;
  data_base64?: string;
  base64_truncated?: boolean;
  saved?: ScratchSaveInfo;
  save_error?: string;
}

export interface BrowserOKResult {
  ok: boolean;
}

export interface OSDateFields {
  year: number;
  month: number;
  day: number;
  hour: number;
  min: number;
  sec: number;
  wday: number;
  yday: number;
  isdst: boolean;
}

// ---- Router-Only Surface (gateway.route scripts, NOT agent loops) ------------

export interface RouterState {
  get<T = unknown>(key: string): T | null;
  set(key: string, value: unknown, opts?: { ttl_seconds?: number }): boolean;
  delete(key: string): boolean;
  list(prefix?: string): Record<string, unknown>;
}

export interface RouterInboxItem {
  agent: string;
  message: Message;
}

export interface RouterDeliverOp {
  type: "deliver";
  agent: string;
  key: string;
  message: Message;
  kind?: "ephemeral" | string;
  identity_group?: string;
}

export interface RouterGlobals {
  readonly router: {
    readonly state: RouterState;
  };
  readonly session: {
    inbox(): RouterInboxItem;
  };
  readonly af: SandclaveGlobals["af"];
  readonly log: SandclaveGlobals["log"];
  readonly runtime: SandclaveGlobals["runtime"];
  readonly json: SandclaveGlobals["json"];
}

// ---- Complete Prelude v2 Globals Surface -------------------------------------

export interface SandclaveGlobals {
  readonly json: {
    /** Pure JS JSON serialization; throws `TypeError` when `JSON.stringify` returns `undefined`. */
    encode(value: unknown): string;
    /** Pure JS JSON deserialization; throws `TypeError` on non-string input or `SyntaxError` on invalid JSON. */
    decode<T = unknown>(text: string): T;
  };
  readonly af: {
    readonly version: 2;
    /** Low-level host op bridge; yields to Go and throws `Error` if `ok` is false. */
    op<T = unknown>(req: { type: string; [key: string]: unknown }): T;
  };
  readonly session: {
    /**
     * Parks the session until the next mailbox message arrives (closes previous turn).
     * @context loop
     * @yields Parks VM; globals survive until unload/reload, use `session.state` for durability
     * @failure Throws `Error` if called outside loop worker
     * @example const msg = session.inbox();
     */
    inbox(): Message;
    /**
     * Replies to the active inbound message (`text` must be a string, not an object).
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if no active message can be replied to or blocked by egress safety
     * @example session.send(msg.text ?? "");
     */
    send(text: string, opts?: SessionSendOpts): void;
    /**
     * Finishes the turn with a structured assistant reply (single-shot per turn).
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if no active message or blocked by safety
     * @example session.reply({ text: res.text, tool_calls: res.tool_calls });
     */
    reply(reply: ReplySpec): boolean;
    /**
     * Streams one text delta fragment of an answer.
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if streaming fails or no active message
     */
    send_delta(text: string): boolean;
    /**
     * Sends proactively to a channel (e.g., on `shell.result` or `timer` turns where `session.send` has no reply target).
     * @capability channel.push
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if capability missing or channel delivery fails
     */
    push(channel: string, reply_to: string | null, text: string, opts?: SessionSendOpts): boolean;
    /**
     * Delivers proactively to a user UUID.
     * @capability channel.push
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if capability missing or user unreachable
     */
    push_user(uuid: string, text: string): boolean;
    /**
     * Skips replying to the active message cleanly without ending the session.
     * @context loop
     * @yields Inline op
     */
    skip(reason?: string): boolean;
    /**
     * Terminates the session permanently; never resumes.
     * @context loop
     * @yields Inline op (terminates loop)
     */
    exit(): never;
    readonly state: {
      /**
       * Stores a JSON value scoped to this session (max 64 KiB/value, 256 keys/session).
       * @capability session.state
       * @context loop
       * @yields Blocking op
       * @failure Throws `Error` if capability missing or limit exceeded
       */
      set(key: string, value: unknown): boolean;
      /**
       * Reads a stored JSON value (`null` when absent).
       * @capability session.state
       * @context loop
       * @yields Blocking op
       */
      get<T = unknown>(key: string): T | null;
      /**
       * Removes a key from session state.
       * @capability session.state
       * @context loop
       * @yields Blocking op
       */
      delete(key: string): boolean;
      /**
       * Returns all stored key-value pairs for this session.
       * @capability session.state
       * @context loop
       * @yields Blocking op
       */
      list(): Record<string, unknown>;
    };
  };
  readonly log: {
    /** Inline op: writes a debug log line. */
    debug(msg: unknown): void;
    /** Inline op: writes an info log line. */
    info(msg: unknown): void;
    /** Inline op: writes a warning log line. */
    warn(msg: unknown): void;
    /** Inline op: writes an error log line. */
    error(msg: unknown): void;
  };
  readonly time: {
    /** Inline op: parks the actor for `seconds` (interruptible by reload/shutdown). */
    sleep(seconds: number): void;
  };
  readonly agent: {
    /**
     * Returns effective agent identity, model, instructions, memory stores, and tenant-aware shell limits (in seconds).
     * @context loop
     * @yields Inline op
     */
    info(): AgentInfo;
    /**
     * Returns deployment config with secrets masked as `{ env }` / `{ cred }` markers.
     * @context loop
     * @yields Inline op
     */
    config(): AgentConfig;
    /**
     * Delivers an async message to another agent or session.
     * @capability agent.send
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if capability missing or `can_contact` denies target
     */
    send(address: string, payload?: Record<string, unknown>): boolean;
    /**
     * Sends a request and awaits `agent.reply` (default 30s).
     * @capability agent.request
     * @context loop
     * @yields Blocking op
     * @units timeoutSeconds in seconds
     * @failure Throws `Error` on timeout, missing capability, or unauthorized contact
     */
    request(address: string, payload?: Record<string, unknown>, timeoutSeconds?: number): Message;
    /**
     * Replies to an incoming request by `msg.provenance.request_id`.
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if `request_id` is unknown, expired, or owned by another recipient
     */
    reply(request_id: string, payload?: Record<string, unknown>): boolean;
    /**
     * Lists visible sessions scoped to contacts.
     * @context loop
     * @yields Blocking op
     */
    list(): AgentSummary[];
    /**
     * Spawns a child session from a spawn profile (`spec` is reserved/unused).
     * @capability agent.spawn
     * @context loop
     * @yields Blocking op
     * @failure Throws `Error` if capability missing or spawn profile unknown
     */
    spawn(profile: string, spec?: Record<string, unknown>): AgentSpawnResult;
  };
  readonly scheduler: {
    /** Blocking op: schedules a repeating timer (`>= 0.1` seconds). `opts` is reserved/unused. */
    every(intervalSeconds: number, opts?: Record<string, unknown>): SchedulerTimerRef;
    /** Blocking op: schedules a one-shot timer (`>= 0` seconds). `opts` is reserved/unused. */
    after(delaySeconds: number, opts?: Record<string, unknown>): SchedulerTimerRef;
    /** Blocking op: schedules a cron subset timer (every-N minutes, `M * * * *`, or `M H * * *`). `opts` is reserved/unused. */
    cron(expr: string, opts?: Record<string, unknown>): SchedulerTimerRef;
    /** Blocking op: cancels a timer by ID. */
    cancel(timer_id: string): boolean;
  };
  readonly store: {
    /** Blocking op (requires `"memory"`): writes a record (`ttl` in whole seconds). */
    put(table: string, key: string, value: unknown, opts?: StorePutOpts): boolean;
    /** Blocking op (requires `"memory"`): reads a single record (`value: null, found: false` when missing). */
    get<T = unknown>(table: string, key: string): StoreGetResult<T>;
    /** Blocking op (requires `"memory"`): queries a store (`table` may be omitted if only one store is configured). */
    query(table?: string, query?: StoreQuery): StoreQueryResult;
    /** Blocking op (requires `"memory"`): deletes a record. */
    delete(table: string, key: string): boolean;
    /** Blocking op (requires `"memory"`, maintenance provenance only): enumerates tenant scopes. */
    scopes(table?: string): string[];
  };
  readonly user: {
    /** Blocking op (requires `"users"`): returns the current turn's user profile or `{ registered: false }`. */
    current(): UserCurrent;
    /** Blocking op (requires `"users"`): returns token usage and quota standing for the current user. */
    usage(): UserUsage;
    /** Blocking op (requires `"users"`): checks whether the user has a stored credential (never exposes value). */
    has_credential(service: string): UserHasCredentialResult;
    /** Blocking op (requires `"users"`, maintenance provenance only): reads one user profile. */
    get(id: string): UserProfile;
    /** Blocking op (requires `"users"`, maintenance provenance only): lists user profiles. */
    list(): UserProfile[] | null;
  };
  readonly memory: {
    /** Routed via `memory_routing_table` (requires `"memory"`, plus `"llm.chat"` when auto-embedding). */
    write(record: MemoryRecord, opts?: TurnWriteOpts): boolean;
    /** Dispatches to `memory_semantic_recall_handler` or `memory_recall_handler` (requires `"memory"`). */
    recall(query?: MemoryRecallQuery | null, opts?: MemoryRecallOpts | null): StoreRecord[];
    readonly turns: {
      /** Blocking op (requires `"memory"`): normalizes, sanitizes, and stores one canonical `TurnRecord`. */
      save(turn: Omit<TurnWriteInput, "type">, opts?: TurnWriteOpts): TurnRecord;
      /** Blocking op (requires `"memory"`): loads recent turns in chronological order (`ts ASC`). */
      recent(opts?: TurnRecentOpts): TurnRecord[];
      /** Blocking op (requires `"memory"`): loads recent turns flattened into valid `ChatMessage[]`. */
      messages(opts?: TurnMessagesOpts): ChatMessage[];
      /** Blocking op (requires `"memory"`): searches stored turns via text/semantic recall with optional `thread` filter. */
      search(query: string, opts?: TurnSearchOpts): TurnHit[];
      /** Pure in-VM helper: flattens `TurnRecord` / `TurnHit` / `StoreRecord` items into valid `ChatMessage[]`. */
      to_messages(items: Array<TurnRecord | TurnHit | StoreRecord>, opts?: TurnFlattenOpts): ChatMessage[];
    };
  };
  readonly tool: {
    /**
     * Register standard tools by name, group or preset. Requires a runtime with the standard tools library.
     * @context top-level
     * @example tool.use("files", { only: ["read", "grep"] })
     */
    use(name: StandardToolName | StandardToolGroup, options?: StandardToolOptions): void;
    /**
     * Register standard tools, groups, presets and static definitions together.
     * Returns frozen model-facing names for a loop's tools option. Visibility and
     * capabilities are still checked at run time. Use tool.builtin for options.
     * @context top-level
     * @yields Pure in-VM registration
     * @failure Throws before registration on invalid entries or duplicate static names
     * @example const lookup = tool.set(["files.list", tool.builtin("files.read", { fixed: { workspace: "docs" } })])
     */
    set(items: readonly (StandardToolName | StandardToolGroup | ToolDefSpec)[]): readonly string[];
    /**
     * Return a fresh editable definition without registering it.
     * @example tool.def(tool.builtin("files.read"))
     */
    builtin(name: StandardToolName, options?: Omit<StandardToolOptions, "only" | "exclude">): StandardToolDefinition;
    /**
     * Declares a model-visible script tool at chunk top level before `loop()`.
     * Pass a static `ToolDefSpec` or a `ToolDefFactory` `(info: AgentInfo) => ToolDefSpec | ToolDefSpec[] | null | undefined` evaluated per turn inside `tools.list()`.
     * @context top-level
     * @yields Pure in-VM registration
     * @failure Throws `TypeError` on invalid spec shape
     */
    def(spec: ToolDefSpec): void;
    def(factory: ToolDefFactory): void;
  };
  readonly tools: {
    /**
     * Returns visible native + script-declared tools (evaluates `tool.def` factories once per call with a single `agent.info()`).
     * @capability tools
     * @context loop
     * @yields Inline op
     */
    list(): ToolSpec[];
    /**
     * Invokes a native tool (blocking, throws on error) or script `tool.def` handler (in-VM, catches throws into `{ ok: false, tool, error }`).
     * @context loop
     * @yields Blocking for native tools; in-VM for script tools
     */
    run(name: string, args?: Record<string, unknown>, opts?: ToolRunOpts): unknown;
  };
  readonly shell: {
    /**
     * Runs a one-shot command in an ephemeral sandbox. Returns `ExecResult` with `ok: true` even on non-zero `exit_code` or `timed_out: true`.
     * @capability shell-exec (the shell execution capability)
     * @context loop
     * @yields Blocking op (parked agent holds no dedicated shell)
     * @units opts.timeout in seconds; duration_ms in milliseconds
     * @failure Throws `Error` only if job could not start or sandbox failed; check `exit_code` and `timed_out`
     */
    run(command: string, opts?: ShellJobOpts): ExecResult;
    /**
     * Starts a background sandbox job; completion arrives as a `shell.result` inbox event (`msg.payload` is `SandboxJob`).
     * @capability shell-exec (the shell execution capability)
     * @context loop
     * @yields Blocking op
     * @units opts.timeout in seconds; duration_ms in milliseconds
     */
    start(command: string, opts?: ShellJobOpts): SandboxJob;
    /**
     * Polls background job state and output tail (`ok: true` is transport status; check `state`, `exit_code`, `timed_out`).
     * @capability shell-exec (the shell execution capability)
     * @context loop
     * @yields Blocking op
     * @units duration_ms in milliseconds
     */
    status(job_id: string): SandboxJob;
    /**
     * Cancels a background job (suppresses remote file write-back).
     * @capability shell-exec (the shell execution capability)
     * @context loop
     * @yields Blocking op
     */
    cancel(job_id: string): SandboxJob;
    /**
     * Inspects or updates project sandbox packages.
     * @capability shell-exec (the shell execution capability)
     * @context loop
     * @yields Blocking op
     */
    packages(opts?: ShellPackagesOpts): ShellPackagesResult;
  };
  readonly ssh: {
    /** Blocking op (requires `"net.ssh"`): opens a persistent remote SSH handle. */
    spawn(opts?: SSHSpawnOpts): SSHHandle;
    /** Blocking op (requires `"net.ssh"`): executes a command on an open SSH handle. */
    exec(handle_id: string, command: string, opts?: SSHExecOpts): SSHExecResult;
    /** Blocking op (requires `"net.ssh"`): reads a text file over SSH. */
    read(handle_id: string, filepath: string): SSHReadResult;
    /** Blocking op (requires `"net.ssh"`): writes a text file over SSH. */
    write(handle_id: string, filepath: string, content: string): boolean;
    /** Blocking op (requires `"net.ssh"`): closes an open SSH handle. */
    close(handle_id: string): boolean;
  };
  readonly http: {
    /** Blocking op (requires `"net.http"`): executes an outbound HTTP request guarded by net ACLs. */
    request(req: HTTPRequest): HTTPResponse;
    /** Blocking op (requires `"net.http"`): HTTP GET helper. */
    get(url: string, opts?: Omit<HTTPRequest, "method" | "url">): HTTPResponse;
    /** Blocking op (requires `"net.http"`): HTTP POST helper (`opts.json` overrides `body`). */
    post(url: string, body?: string, opts?: Omit<HTTPRequest, "method" | "url" | "body">): HTTPResponse;
  };
  readonly os: {
    /** Inline op (requires `"os.env"`; disabled in hosted/cell mode): reads an allow-listed host env var. */
    env(name: string): string;
    /** Pure native call: current UTC Unix seconds (takes no arguments). */
    time(): number;
    /** Pure JS helper: UTC date components or formatted strftime string. */
    date(): OSDateFields;
    date(ts: number): OSDateFields;
    date(format: "" | "*t" | "!*t", ts?: number): OSDateFields;
    date(format: string, ts?: number): string;
    date(format?: string | number, ts?: number): OSDateFields | string;
  };
  readonly search: {
    /** Inline op (requires `"net.search"`): lists enabled search engines and default engine. */
    engines(): SearchEnginesResult;
    /** Blocking op (requires `"net.search"`): searches the web via configured native engines. */
    web(query: string, opts?: SearchWebOpts): SearchWebResponse;
  };
  readonly browser: {
    /** Blocking op (requires `"net.browser"`): opens an isolated Playwright page handle. */
    open(opts?: BrowserOpenOpts): BrowserPageInfo;
    /** Blocking op (requires `"net.browser"`): navigates an open page handle to a URL. */
    goto(handle: string, url: string, opts?: BrowserGotoOpts): BrowserGotoResult;
    /** Blocking op (requires `"net.browser"`): clicks an element matched by selector. */
    click(handle: string, selector: string, opts?: BrowserClickOpts): BrowserOKResult;
    /** Blocking op (requires `"net.browser"`): clears and fills an input/textarea. */
    fill(handle: string, selector: string, value: string, opts?: BrowserActionOpts): BrowserOKResult;
    /** Blocking op (requires `"net.browser"`): types characters into an element. */
    type(handle: string, selector: string, text: string, opts?: BrowserTypeOpts): BrowserOKResult;
    /** Blocking op (requires `"net.browser"`): presses a keyboard key on an element. */
    press(handle: string, selector: string, key: string, opts?: BrowserActionOpts): BrowserOKResult;
    /** Blocking op (requires `"net.browser"`): waits until selector satisfies state. */
    wait_for(handle: string, selector: string, opts?: BrowserWaitOpts): BrowserOKResult;
    /** Blocking op (requires `"net.browser"`): extracts text, markdown, html, or links from page. */
    content(handle: string, opts?: BrowserContentOpts): BrowserContentResult;
    /** Blocking op (requires `"net.browser"`): captures screenshot (auto-saved to scratch when files enabled). */
    screenshot(handle: string, opts?: BrowserScreenshotOpts): BrowserScreenshotResult;
    /** Blocking op (requires `"net.browser"`): evaluates JS expression in page context. */
    eval<TResult = unknown>(handle: string, expression: string, arg?: unknown): { ok: boolean; value: TResult };
    /** Blocking op (requires `"net.browser"`): closes a browser page handle. */
    close(handle: string): BrowserOKResult;
  };
  readonly runtime: {
    /** Inline op (no capability required): returns boot-snapshotted triggers (available in loops & router). */
    triggers(): RuntimeTriggersResult;
  };
  readonly credential: {
    /** Blocking op: reads an engine-wide credential listed in the agent's `credentials` allow-list. */
    get(name: string): CredentialResult;
  };
  readonly mail: {
    /** Blocking op (requires `"net.mail"`): fetches IMAP messages using per-user `auth: { service }`. */
    imap_fetch(opts: MailImapFetchOpts): MailImapFetchResult;
    /** Blocking op (requires `"net.mail"`): sends SMTP email using per-user `auth: { service }`. */
    smtp_send(opts: MailSmtpSendOpts): MailSmtpSendResult;
  };
  readonly llm: {
    /** Blocking op (requires `"llm.chat"`): runs one chat completion call. */
    chat(messages: ChatMessage[], opts?: LLMChatOpts): ChatResponse;
    /** Blocking op (requires `"llm.chat"`): forwards the current normalized chat request (sampling options under `opts.params`). */
    forward(opts?: LLMForwardOpts): ChatResponse;
    /** Blocking op (requires `"llm.chat"`): generates embeddings for text and/or media parts. */
    embed(inputs: string | MediaPart | Array<string | MediaPart>, opts?: LLMEmbedOpts): LLMEmbedResult;
    /** Blocking op (requires `"llm.chat"`): reranks documents (0-based indices). */
    rerank(query: string, documents: string[], opts?: LLMRerankOpts): LLMRerankResult;
    /** Blocking op (requires `"llm.chat"`): evaluates closed-set boolean, choice, or score questions. */
    decide(
      input: string | MediaPart | MediaPart[] | Record<string, unknown>,
      questions: Record<string, DecisionQuestion> | Array<DecisionQuestion & { name: string }>,
      opts?: LLMDecideOpts,
    ): DecisionResponse;
    /** Blocking op (requires `"llm.chat"`): returns an ES6 iterable yielding `string` text deltas. */
    stream(messages: ChatMessage[], opts?: LLMChatOpts): LLMStream;
  };
  readonly chat: {
    /** Returns the current normalized chat or Messages request (requires "llm.chat", 4 MiB limit). */
    request(): ChatRequest;
  };
  readonly openai: {
    /** Inline op (requires `"llm.chat"`): returns the current OpenAI-channel request (refused above 4 MiB). */
    request(): ChatRequest;
  };
  readonly files: {
    /** Blocking op (requires `"files"`): writes UTF-8 text, base64 `data`, or existing `handle`. */
    put(project: string, path: string, content: FilePutContent, opts?: FilePutOpts): FileEntryResult;
    /** Blocking op (requires `"files"`): reads file metadata and blob handle without loading content. */
    meta(project: string, path: string): FileEntryResult;
    /** Blocking op (requires `"files"`): reads bounded UTF-8 text and line metadata. */
    read(project: string, path: string, opts?: FileReadOpts): FileReadResult;
    /** Blocking op (requires `"files"`): searches text across project files. */
    grep(project: string, pattern: string, opts?: FileGrepOpts): FileGrepResult;
    /** Blocking op (requires `"files"`): applies exact search-and-replace edits with optional CAS revision check. */
    patch(project: string, path: string, patch: FilePatchInput, opts?: FilePatchOpts): FilePatchResult;
    /** Blocking op (requires `"files"`): lists files under `prefix`. */
    list(project: string, prefix?: string): FileListResult;
    /** Blocking op (requires `"files"`): returns project names in the caller's own scope. */
    projects(): string[];
    /** Blocking op (requires `"files"`): deletes a file from the working tree. */
    delete(project: string, path: string): { ok: boolean };
    /** Blocking op (requires `"files"`): creates an immutable snapshot commit. */
    commit(project: string, opts?: FileCommitOpts): FileCommitResult;
    /** Blocking op (requires `"files"`): read-only resolution of a ref or commit ID to a FileManifest (grants handles without modifying the working tree). */
    checkout(project: string, ref: string): FileCheckoutResult;
    readonly scratch: {
      /** Blocking op (requires `"files"`): writes a session-scoped scratch file. */
      put(name: string, content: FilePutContent, opts?: FilePutOpts): FileEntryResult;
      /** Blocking op (requires `"files"`): reads scratch file metadata and blob handle. */
      meta(name: string): FileEntryResult;
      /** Blocking op (requires `"files"`): reads bounded UTF-8 text from a scratch file. */
      read(name: string, opts?: FileReadOpts): FileReadResult;
      /** Blocking op (requires `"files"`): searches text across scratch files. */
      grep(pattern: string, opts?: FileGrepOpts): FileGrepResult;
      /** Blocking op (requires `"files"`): applies exact search-and-replace edits to a scratch file. */
      patch(name: string, patch: FilePatchInput, opts?: FilePatchOpts): FilePatchResult;
      /** Blocking op (requires `"files"`): lists session scratch files. */
      list(): FileListResult;
    };
  };
}

declare global {
  const json: SandclaveGlobals["json"];
  const af: SandclaveGlobals["af"];
  const session: SandclaveGlobals["session"];
  const log: SandclaveGlobals["log"];
  const time: SandclaveGlobals["time"];
  const agent: SandclaveGlobals["agent"];
  const scheduler: SandclaveGlobals["scheduler"];
  const store: SandclaveGlobals["store"];
  const user: SandclaveGlobals["user"];
  const memory: SandclaveGlobals["memory"];
  const tool: SandclaveGlobals["tool"];
  const tools: SandclaveGlobals["tools"];
  const shell: SandclaveGlobals["shell"];
  const ssh: SandclaveGlobals["ssh"];
  const http: SandclaveGlobals["http"];
  const os: SandclaveGlobals["os"];
  const search: SandclaveGlobals["search"];
  const browser: SandclaveGlobals["browser"];
  const runtime: SandclaveGlobals["runtime"];
  const credential: SandclaveGlobals["credential"];
  const mail: SandclaveGlobals["mail"];
  const llm: SandclaveGlobals["llm"];
  const chat: SandclaveGlobals["chat"];
  const openai: SandclaveGlobals["openai"];
  const files: SandclaveGlobals["files"];

  /** Builtin support chunk helper (`plugin:token_budget`): trims history to token budget (default 6000). */
  function token_budget(messages: ChatMessage[], budget?: number): ChatMessage[];
  /** Builtin support chunk hook (`plugin:routing_table`): maps a memory record to target store writes. */
  function memory_routing_table(record?: MemoryRecord | null): MemoryRouteTarget[];
  /** Builtin support chunk hook (`plugin:recency`): default recall handler for `memory.recall()`. */
  function memory_recall_handler(query?: MemoryRecallQuery | null, opts?: MemoryRecallOpts | null): StoreRecord[];
  /** Builtin support chunk hook (`plugin:semantic`): embedding + rerank recall handler for `memory.recall()`. */
  function memory_semantic_recall_handler(query?: MemoryRecallQuery | null, opts?: MemoryRecallOpts | null): StoreRecord[];
}
