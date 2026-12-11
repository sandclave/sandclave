// Sandclave TypeScript Scripting API (Prelude v2: QuickJS-NG Loops, External APIs & Safety Filters)

export interface AuthRef {
  service: string;
}

export interface MediaPart {
  type: "text" | "image" | "audio" | "file" | string;
  text?: string;
  mime?: string;
  handle?: string;
  url?: string;
  data?: string;
  name?: string;
  [key: string]: unknown;
}

export interface HTTPRequest {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  query_params?: Record<string, string>;
  body?: string;
  json?: unknown;
  /** Host-injected stored credential service name (never exposed to scripts). */
  auth_service?: string;
  auth?: AuthRef;
  timeout?: number;
  timeout_ms?: number;
  save_to?: string;
  idempotency_key?: string;
  response_encoding?: "text" | "base64";
}

export interface HTTPResponse {
  ok: boolean;
  status: number;
  headers: Record<string, string>;
  body: string;
  body_base64?: string;
  truncated?: boolean;
  saved_to?: string;
}

// ---- External API Extensions (TypeScript/QuickJS-NG & Wasm/wazero) ---------

export interface ExtLogger {
  debug(msg: string): void;
  info(msg: string): void;
  warn(msg: string): void;
  error(msg: string): void;
}

export interface ExtHTTPClient {
  request(req: HTTPRequest): HTTPResponse;
}

/**
 * Capability-scoped host object handed as the 2nd argument to External API actions.
 */
export interface ExtHost {
  readonly log: ExtLogger;
  readonly http: ExtHTTPClient;
}

export type ExtAction<TArgs = Record<string, unknown>, TResult = unknown> = (
  args: TArgs,
  host: ExtHost,
) => TResult;

// ---- Safety Script Filters ---------------------------------------------------

export interface SafetyIngressInput {
  message: string;
  source: "channel" | "agent" | "scheduler" | "system" | string;
  session_id: string;
  annotations: Record<string, string>;
}

export interface SafetyIngressResult {
  text?: string;
  drop?: boolean;
  skip?: boolean;
  refusal?: string;
  reason?: string;
  /** Override the model used for this turn (e.g. "strong-model"). */
  redirect?: string;
  model?: string;
  directive?: string;
  directives?: string[];
  annotations?: Record<string, string>;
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
  annotations?: Record<string, string>;
}

// ---- Session, Messages & LLM Contracts ---------------------------------------

export interface Provenance {
  kind: string;
  principal?: string;
  user_uuid?: string;
  membership_uuid?: string;
  request_id?: string;
  [key: string]: unknown;
}

export interface Message {
  id: string;
  type: string;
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

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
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
  thinking?: string;
  thinking_blocks?: Array<Record<string, unknown>>;
  tool_calls?: ToolCallSpec[];
  finish_reason: string;
  usage?: Usage;
  media?: MediaPart[];
}

export interface ReplySpec {
  text?: string;
  tool_calls?: ToolCallSpec[];
  finish_reason?: string;
  usage?: Usage;
  reasoning?: string;
  thinking?: string;
}

export interface StreamEvent {
  type?: string;
  text?: string;
  delta?: string;
  done?: boolean;
  [key: string]: unknown;
}

export interface ToolSpec {
  type?: "function";
  function?: {
    name: string;
    description?: string;
    parameters?: Record<string, unknown>;
  };
  [key: string]: unknown;
}

export interface ToolDefSpec {
  name: string;
  description?: string;
  params?: Record<string, unknown>;
  handler(args: Record<string, unknown>): unknown;
}

// ---- Sandbox Shell, SSH, Files & Store ---------------------------------------

export interface ShellJobOpts {
  project?: string;
  environment?: string;
  workdir?: string;
  env?: Record<string, string>;
  packages?: string[];
  timeout?: number;
}

export interface ShellPackagesOpts {
  action?: "list" | "add" | "remove" | "set" | "clear";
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

export interface ExecResult {
  ok: boolean;
  stdout: string;
  stderr: string;
  exit_code: number;
  duration_ms: number;
  timed_out?: boolean;
  truncated?: boolean;
  project?: string;
  environment?: string;
  changed?: string[];
  deleted?: string[];
  conflicts?: string[];
  skipped?: string[];
}

export interface SandboxJob {
  ok: boolean;
  id: string;
  state: string;
  project?: string;
  command?: string;
  started_at?: number;
  ended_at?: number;
  stdout?: string;
  stderr?: string;
  exit_code?: number;
  timed_out?: boolean;
  truncated?: boolean;
  duration_ms?: number;
  error?: string;
  changed?: string[];
  deleted?: string[];
  conflicts?: string[];
  skipped?: string[];
}

export interface SSHSpawnOpts {
  host?: string;
  user?: string;
  password?: string;
  key_file?: string;
  workdir?: string;
  env?: Record<string, string>;
  project?: string;
  ref?: string;
  volumes?: string[];
  scratch_mount?: string;
  shell_opts?: Record<string, unknown>;
}

export interface SSHHandle {
  id: string;
  provider: string;
  state: number;
}

export interface FileEntry {
  project?: string;
  path: string;
  size?: number;
  mime?: string;
  handle?: string;
  ts?: number;
  revision?: number;
  exec?: boolean;
  updated_at?: number;
  [key: string]: unknown;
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

export interface FilePatchResult {
  ok: boolean;
  entry: FileEntry;
  replacements: number;
  previous_revision: number;
}

export interface StoreQuery {
  kind?: "all" | "prefix" | "exact" | "fts" | "vector" | string;
  prefix?: string;
  key?: string;
  text?: string;
  vector?: number[];
  limit?: number;
  scope?: string;
  [key: string]: unknown;
}

export interface StoreRecord {
  key: string;
  value: unknown;
  meta?: Record<string, unknown>;
  score?: number;
}

export interface StoreQueryResult {
  records: StoreRecord[];
}

export interface AgentInfo {
  name?: string;
  session_id?: string;
  memory?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface UserInfo {
  ok: boolean;
  registered: boolean;
  id?: string;
  display_name?: string;
  identities?: Array<Record<string, unknown>>;
}

export interface SearchWebOpts {
  engine?: string;
  count?: number;
  time_range?: "OneDay" | "OneWeek" | "OneMonth" | "OneYear" | string;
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
  time_cost_ms?: number;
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

export interface BrowserWaitOpts {
  state?: "visible" | "hidden" | "attached" | "detached" | string;
  timeout_ms?: number;
}

export interface BrowserContentOpts {
  mode?: "text" | "html" | "markdown" | "links";
  max_chars?: number;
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
  links?: BrowserLink[];
  count?: number;
  chars?: number;
  truncated?: boolean;
  saved?: { name: string; handle: string; size: number };
  save_error?: string;
}

export interface BrowserScreenshotOpts {
  full_page?: boolean;
  format?: "png" | "jpeg";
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
  saved?: { name: string; handle: string; size: number };
  save_error?: string;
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

// ---- External API Extension Client -------------------------------------------

export interface APIDescriptor {
  name: string;
  version?: string;
  description?: string;
  runtime: "script" | "wasm";
  actions: Record<
    string,
    {
      description?: string;
      expose_as_tool?: boolean;
      needs_confirm?: boolean;
      parameters?: Record<string, unknown>;
    }
  >;
}

export interface BatchAPICall {
  api: string;
  action: string;
  args?: Record<string, unknown>;
  idempotency_key?: string;
}

export interface BatchAPIResult {
  ok: boolean;
  data?: unknown;
  error?: string;
}

export interface ExtAPIBase {
  list(): APIDescriptor[];
  call<TResult = unknown>(
    api: string,
    action: string,
    args?: Record<string, unknown>,
    opts?: { idempotency_key?: string },
  ): TResult;
  batch(calls: BatchAPICall[]): BatchAPIResult[];
}

export type ExtAPINamespace = ExtAPIBase &
  Record<
    string,
    | Record<string, (args?: Record<string, unknown>) => unknown>
    | ExtAPIBase[keyof ExtAPIBase]
  >;

// ---- Complete Prelude v2 Globals Surface -------------------------------------

export interface SandclaveGlobals {
  readonly json: {
    encode(value: unknown): string;
    decode<T = unknown>(text: string): T;
  };
  readonly af: {
    readonly version: number;
    op<T = unknown>(req: Record<string, unknown>): T;
  };
  readonly session: {
    inbox(): Message;
    send(text: string, opts?: { attachments?: MediaPart[] }): void;
    reply(reply: ReplySpec): boolean;
    send_delta(text: string): boolean;
    push(
      channel: string,
      reply_to: string | null,
      text: string,
      opts?: { attachments?: MediaPart[] },
    ): boolean;
    push_user(uuid: string, text: string): boolean;
    skip(reason?: string): boolean;
    exit(): void;
    readonly state: {
      set(key: string, value: unknown): boolean;
      get<T = unknown>(key: string): T | undefined;
      delete(key: string): boolean;
      list(): Record<string, unknown>;
    };
  };
  readonly log: {
    debug(msg: unknown): void;
    info(msg: unknown): void;
    warn(msg: unknown): void;
    error(msg: unknown): void;
  };
  readonly time: {
    sleep(seconds: number): void;
  };
  readonly agent: {
    info(): AgentInfo;
    config(): Record<string, unknown>;
    send(address: string, payload?: Record<string, unknown>): boolean;
    request(
      address: string,
      payload?: Record<string, unknown>,
      timeoutSeconds?: number,
    ): Message;
    reply(request_id: string, payload?: Record<string, unknown>): boolean;
    list(): Array<{ session_id: string; agent: string; parent_id?: string }>;
    spawn(
      profile: string,
      spec?: Record<string, unknown>,
    ): { address: string; session_id: string; agent: string };
  };
  readonly scheduler: {
    every(intervalSeconds: number, opts?: Record<string, unknown>): { id: string };
    after(delaySeconds: number, opts?: Record<string, unknown>): { id: string };
    cron(expr: string, opts?: Record<string, unknown>): { id: string };
    cancel(timer_id: string): boolean;
  };
  readonly store: {
    put(
      table: string,
      key: string,
      value: unknown,
      opts?: { ttl?: number; vector?: number[] },
    ): boolean;
    get<T = unknown>(table: string, key: string): { value: T; found: boolean };
    query(table: string, query?: StoreQuery): StoreQueryResult;
    delete(table: string, key: string): boolean;
    scopes(table: string): string[];
  };
  readonly user: {
    current(): UserInfo;
    usage(): { input: number; output: number; used: number; limit: number };
    has_credential(service: string): { ok: boolean; present: boolean };
    get(id: string): Record<string, unknown>;
    list(): Array<Record<string, unknown>>;
  };
  readonly memory: {
    write(record: Record<string, unknown>): boolean;
    recall(query: string, opts?: Record<string, unknown>): StoreRecord[];
  };
  readonly tool: {
    def(spec: ToolDefSpec): void;
  };
  readonly tools: {
    list(): ToolSpec[];
    run(
      name: string,
      args?: Record<string, unknown>,
      opts?: { idempotency_key?: string },
    ): unknown;
  };
  readonly shell: {
    run(command: string, opts?: ShellJobOpts): ExecResult;
    start(command: string, opts?: ShellJobOpts): { id: string; state: string };
    status(job_id: string): SandboxJob;
    cancel(job_id: string): SandboxJob;
    packages(opts?: ShellPackagesOpts): ShellPackagesResult;
  };
  readonly ssh: {
    spawn(opts?: SSHSpawnOpts): SSHHandle;
    exec(handle_id: string, command: string, opts?: { timeout?: number }): ExecResult;
    read(handle_id: string, filepath: string): { ok: boolean; path: string; content: string };
    write(handle_id: string, filepath: string, content: string): boolean;
    close(handle_id: string): boolean;
  };
  readonly http: {
    request(req: HTTPRequest): HTTPResponse;
    get(url: string, opts?: Omit<HTTPRequest, "method" | "url">): HTTPResponse;
    post(
      url: string,
      body?: string,
      opts?: Omit<HTTPRequest, "method" | "url" | "body">,
    ): HTTPResponse;
  };
  readonly os: {
    env(name: string): string;
    time(): number;
    date(format?: string | number, ts?: number): OSDateFields | string;
  };
  readonly search: {
    engines(): { engines: string[]; default: string };
    web(query: string, opts?: SearchWebOpts): SearchWebResponse;
  };
  readonly browser: {
    open(opts?: BrowserOpenOpts): BrowserPageInfo;
    goto(handle: string, url: string, opts?: BrowserGotoOpts): BrowserGotoResult;
    click(handle: string, selector: string, opts?: BrowserClickOpts): { ok: boolean };
    fill(
      handle: string,
      selector: string,
      value: string,
      opts?: { timeout_ms?: number },
    ): { ok: boolean };
    type(handle: string, selector: string, text: string, opts?: BrowserTypeOpts): { ok: boolean };
    press(
      handle: string,
      selector: string,
      key: string,
      opts?: { timeout_ms?: number },
    ): { ok: boolean };
    wait_for(handle: string, selector: string, opts?: BrowserWaitOpts): { ok: boolean };
    content(handle: string, opts?: BrowserContentOpts): BrowserContentResult;
    screenshot(handle: string, opts?: BrowserScreenshotOpts): BrowserScreenshotResult;
    eval<TResult = unknown>(
      handle: string,
      expression: string,
      arg?: unknown,
    ): { ok: boolean; value: TResult };
    close(handle: string): { ok: boolean };
  };
  readonly runtime: {
    triggers(): { ok: boolean; triggers: Array<Record<string, unknown>> };
  };
  readonly credential: {
    get(name: string): { ok: boolean; name: string; value: string };
  };
  readonly mail: {
    imap_fetch(opts: {
      host?: string;
      port?: number;
      user?: string;
      mailbox?: string;
      unseen?: boolean;
      limit?: number;
      auth?: AuthRef;
    }): { ok: boolean; mailbox: string; count: number; messages: Array<Record<string, unknown>> };
    smtp_send(opts: {
      host?: string;
      port?: number;
      user?: string;
      from?: string;
      to: string[];
      subject?: string;
      text_body?: string;
      body?: string;
      auth?: AuthRef;
    }): { ok: boolean; sent: boolean };
  };
  readonly llm: {
    chat(messages: ChatMessage[], opts?: Record<string, unknown>): ChatResponse;
    forward(opts?: Record<string, unknown>): ChatResponse;
    embed(
      inputs: string | Array<string | MediaPart>,
      opts?: Record<string, unknown>,
    ): { vectors: number[][]; usage?: Usage };
    rerank(
      query: string,
      documents: string[],
      opts?: Record<string, unknown>,
    ): { results: Array<{ index: number; relevance_score?: number; score?: number }> };
    decide(
      input: string | MediaPart | MediaPart[] | Record<string, unknown>,
      questions: Record<string, DecisionQuestion> | Array<DecisionQuestion & { name: string }>,
      opts?: { model?: string },
    ): DecisionResponse;
    stream(
      messages: ChatMessage[],
      opts?: Record<string, unknown>,
    ): Iterable<StreamEvent | string>;
  };
  readonly openai: {
    request(): Record<string, unknown>;
  };
  readonly files: {
    put(
      project: string,
      path: string,
      content: string | { data?: string; handle?: string; mime?: string },
      opts?: { mime?: string },
    ): { ok: boolean; entry: FileEntry };
    meta(project: string, path: string): { ok: boolean; entry: FileEntry };
    read(project: string, path: string, opts?: FileReadOpts): FileReadResult;
    grep(project: string, pattern: string, opts?: FileGrepOpts): FileGrepResult;
    patch(
      project: string,
      path: string,
      patch:
        | (FilePatchEdit & FilePatchOpts)
        | FilePatchEdit[]
        | { edits: FilePatchEdit[]; expected_revision?: number },
      opts?: FilePatchOpts,
    ): FilePatchResult;
    list(project: string, prefix?: string): { ok: boolean; entries: FileEntry[] };
    projects(): { ok: boolean; projects: string[] };
    delete(project: string, path: string): { ok: boolean };
    commit(
      project: string,
      opts?: { ref?: string; message?: string },
    ): { ok: boolean; commit: string };
    checkout(
      project: string,
      ref: string,
    ): { ok: boolean; manifest: Record<string, unknown> };
    readonly scratch: {
      put(
        name: string,
        content: string | { data?: string; handle?: string; mime?: string },
        opts?: { mime?: string },
      ): { ok: boolean; entry: FileEntry };
      meta(name: string): { ok: boolean; entry: FileEntry };
      read(name: string, opts?: FileReadOpts): FileReadResult;
      grep(pattern: string, opts?: FileGrepOpts): FileGrepResult;
      patch(
        name: string,
        patch:
          | (FilePatchEdit & FilePatchOpts)
          | FilePatchEdit[]
          | { edits: FilePatchEdit[]; expected_revision?: number },
        opts?: FilePatchOpts,
      ): FilePatchResult;
      list(): { ok: boolean; entries: FileEntry[] };
    };
  };
  readonly api: ExtAPINamespace;
}

export interface DecisionQuestion {
  type: "boolean" | "noul" | "predicate" | "choice" | "score";
  instructions: string;
  criteria?: Record<string, string> | string[];
  choices?: Array<string | { value: string; description?: string }>;
  levels?: Array<string | { label: string; description?: string }>;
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
  usage?: Usage;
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
  const openai: SandclaveGlobals["openai"];
  const files: SandclaveGlobals["files"];
  const api: SandclaveGlobals["api"];
}
