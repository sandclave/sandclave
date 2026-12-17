declare module "sandclave:loops/v1" {
  export interface LoopOptions {
    /**
     * Model-facing names or ToolSpec entries from tools.list(), in any combination.
     * Each turn resolves the current visible definition by name. A spec cannot
     * register a tool or override its schema. Omit or pass [] to skip discovery.
     */
    tools?: readonly (string | import("./af").ToolSpec)[];
    /** Tool batches, 1–8 (default 3). A final model call without tools may follow. */
    maxToolRounds?: number;
    /** Total calls across batches, 1–32 (default 8). */
    maxToolCalls?: number;
  }

  export type TurnFailure =
    | "tool_unavailable"
    | "invalid_call"
    | "tool_failed"
    | "limit_reached"
    | "model_failed"
    | "empty_response";

  export type TurnResult =
    | { ok: true; text: string; rounds: number; calls: number }
    | { ok: false; reason: TurnFailure; rounds: number; calls: number };

  export interface AssistantOptions extends LoopOptions {
    /** Recent turns from this session and sender, 1–100, default 20. */
    history?: number;
  }

  type TextMessage = import("./af").UserTextMessage;
  type InboxMessage = import("./af").Message;
  type TextHandler = (msg: TextMessage) => string | TurnResult;
  type RequestHandler = (msg: import("./af").AgentRequestMessage) => Record<string, unknown>;
  type EventHandler = (msg: InboxMessage) => void;

  export interface EventHandlers {
    text?: TextHandler;
    request?: RequestHandler;
    timer?: EventHandler;
    cron?: EventHandler;
    boot?: EventHandler;
    shellResult?: EventHandler;
    fallback?: EventHandler;
  }

  export interface RouteOptions {
    /** Literal keys map to handlers or explicit agent addresses. */
    routes: Record<string, string | TextHandler>;
    fallback: string | TextHandler;
    /** Defaults to the first whitespace-delimited word, including any slash. */
    select?: (msg: TextMessage) => string;
    timeoutSeconds?: number;
  }

  export const loops: {
    /** Own the inbox and reply to each nonblank user text with a stateless turn. */
    readonly chat: (options?: LoopOptions) => void;
    /**
     * Own the inbox and skip events other than nonblank user text.
     * Return one nonblank reply or a TurnResult. The wrapper handles sending
     * and uses a generic reply on turn failure. Handler exceptions propagate.
     */
    readonly onText: (handler: (msg: import("./af").UserTextMessage) => string | TurnResult) => void;
    /**
     * Run a bounded model/tool exchange without automatic inbox, send or memory operations.
     * A string uses the effective agent instructions and one user message.
     * An array is the complete context. Include agent.info().instructions
     * explicitly if desired. Supply complete tool call/result pairs with IDs.
     * Input messages are never modified. Host safety policy still applies.
     */
    readonly turn: (input: string | readonly import("./af").ChatMessage[], options?: LoopOptions) => TurnResult;
    /** Reply with budgeted history and save successful text pairs. Requires memory. */
    readonly assistant: (options?: AssistantOptions) => void;
    /** One assistant exchange without inbox or delivery. Saves before delivery. */
    readonly respond: (msg: TextMessage, options?: AssistantOptions) => TurnResult;
    /** Effective instructions, scoped history and current input within the history budget. */
    readonly context: (msg: TextMessage, limit?: number) => import("./af").ChatMessage[];
    /** Read recent dialogue without tool transcripts. */
    readonly history: (msg: TextMessage, limit?: number) => import("./af").ChatMessage[];
    /** Store the user text and final reply in the same partition as history. */
    readonly remember: (msg: TextMessage, text: string) => import("./af").TurnRecord;
    /** Plan each text goal, then execute one bounded tool turn. */
    readonly agent: (options?: LoopOptions) => void;
    /** Draft a task plan without tools. */
    readonly plan: (goal: string) => TurnResult;
    /** Plan and execute one goal without inbox or delivery. */
    readonly execute: (goal: string, options?: LoopOptions) => TurnResult;
    /** Own the inbox. Return replies from text and request handlers. Other handlers own delivery. */
    readonly events: (handlers: EventHandlers) => void;
    /** Handle one event, including delivery or skip. */
    readonly dispatch: (msg: InboxMessage, handlers: EventHandlers) => void;
    /** Reply to correlated agent requests only. */
    readonly worker: (handler: RequestHandler) => void;
    /** Request a worker payload. Host contact and timeout errors propagate. */
    readonly delegate: (address: string, payload: Record<string, unknown>, timeoutSeconds?: number) => Record<string, unknown>;
    /** Route incoming text to local handlers or approved contacts. */
    readonly router: (options: RouteOptions) => void;
    /** Route one message without sending the final reply. */
    readonly route: (msg: TextMessage, options: RouteOptions) => string | TurnResult;
    /** Register a repeating interval in seconds or a scheduler cron expression. Requires session.state and scheduler. */
    readonly schedule: (when: number | string, handler: EventHandler) => void;
    /** Chain 1–16 prompts or functions, stopping on the first failed turn. */
    readonly workflow: (input: string, steps: readonly (string | ((value: string) => string | TurnResult))[]) => TurnResult;
    /** Search the same session and sender partition as history. Requires a searchable dialogue store. */
    readonly recall: (msg: TextMessage, limit?: number) => import("./af").TurnHit[];
    /** Revise a draft against criteria in a tool-free turn. */
    readonly evaluate: (draft: string, criteria: string) => TurnResult;
    /** Run 1–3 revision passes, stopping at the first failure. */
    readonly review: (draft: string, criteria: string, iterations?: number) => TurnResult;
    /** Process at most 32 items sequentially. Exceptions stop the batch. */
    readonly batch: <T, R>(items: readonly T[], process: (item: T, index: number) => R) => R[];
    /** Search 1–10 results (default 5) for each message and answer with source links. */
    readonly researcher: (options?: { count?: number }) => void;
    /** Request 1–8 distinct agent:<name> workers sequentially, then synthesize. Timeout per worker, 1–60 seconds. */
    readonly supervisor: (options: { workers: readonly string[]; timeoutSeconds?: number }) => void;
    /** Save the first and changed top result on an interval (seconds) or cron. Set both destinations to enable channel.push. */
    readonly monitor: (options: { query: string; every: number | string } & ({ channel?: ""; replyTo?: "" } | { channel: string; replyTo: string })) => void;
    /** Generate a draft for each text message and revise it 1–3 times (default 1). */
    readonly reviewer: (options: { criteria: string; iterations?: number }) => void;
    /** Retry a tool-free model failure only, up to 3 attempts in total. */
    readonly retry: (input: string, attempts?: number) => TurnResult;
  };
}
