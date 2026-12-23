declare module "sandclave:loops/v2" {
  export type TextMessage = import("./af").UserTextMessage;
  type Message = import("./af").Message;
  type ChatMessage = import("./af").ChatMessage;
  type ToolList = readonly (string | import("./af").ToolSpec)[];

  export interface LoopOptions {
    /** Visible names or ToolSpec selectors. Each turn resolves the current host definitions. */
    tools?: ToolList;
    /** Host-configured model name. Defaults to the agent model. */
    model?: string;
    /** Tool batches, 1–8 (default 3). A final model call without tools may follow. */
    maxToolRounds?: number;
    /** Total calls across batches, 1–32 (default 8). */
    maxToolCalls?: number;
    /** Model attempts per request, 1–3 (default 1). Completed tool calls never replay. */
    modelAttempts?: number;
  }

  export interface BehaviorOptions {
    /** Select tools once per message. An empty array disables discovery. */
    tools?: ToolList | ((msg: TextMessage) => ToolList);
    /** Select a configured model once per message. */
    model?: string | ((msg: TextMessage) => string);
    /** Tool batches, 1–8 (default 3). */
    maxToolRounds?: number;
    /** Total calls across batches, 1–32 (default 8). */
    maxToolCalls?: number;
    /** Model attempts per request, 1–3 (default 1). Completed tool calls never replay. */
    modelAttempts?: number;
  }

  export interface AssistantOptions extends BehaviorOptions {
    /** Recent turns from this session and sender, 1–100 (default 20). */
    history?: number;
    /** Edit the complete context before the token budget is applied. */
    context?: (msg: TextMessage, messages: ChatMessage[]) => readonly ChatMessage[];
    /** Change successful text before saving and returning it. */
    transform?: (msg: TextMessage, text: string) => string;
    /** Save before delivery by default. Set false to own writes while still reading history. */
    remember?: boolean;
  }

  export type TurnFailure = "tool_unavailable" | "invalid_call" | "tool_failed" | "limit_reached" | "model_failed" | "empty_response" | "worker_failed";
  export type TurnResult =
    | { ok: true; text: string; rounds: number; calls: number }
    | { ok: false; reason: TurnFailure; rounds: number; calls: number };
  export type Behavior = (msg: TextMessage) => TurnResult;
  export type Skip = { readonly skip: true; readonly reason: string };
  export type TextHandler = (msg: TextMessage) => string | TurnResult | Skip;
  type EventHandler = (msg: Message) => void;
  export interface Schedule {
    readonly id: string;
    readonly timerId: string;
    readonly handler: EventHandler;
  }
  export interface EventHandlers {
    text?: TextHandler;
    request?: (msg: import("./af").AgentRequestMessage) => Record<string, unknown>;
    timer?: EventHandler | Schedule | readonly Schedule[];
    cron?: EventHandler;
    boot?: EventHandler;
    shellResult?: (msg: import("./af").ShellResultMessage) => void;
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

  /** Own the inbox and deliver each returned text reply once. Other event callbacks own their effects. */
  export const run: (handlers: TextHandler | EventHandlers) => never;
  /** Handle one message, including delivery, correlated replies and intentional skips. */
  export const dispatch: (msg: Message, handlers: TextHandler | EventHandlers) => void;
  /** Return from a text handler to decline delivery. No host operation until dispatch. */
  export const skip: (reason?: string) => Skip;
  /** Narrow nonblank inbound user text. */
  export const isText: (msg: Message) => msg is TextMessage;
  /** Narrow an agent request with a correlated request ID and payload. */
  export const isRequest: (msg: Message) => msg is import("./af").AgentRequestMessage;
  /** Narrow a background job completion with a job payload. */
  export const isShellResult: (msg: Message) => msg is import("./af").ShellResultMessage;
  /** Create a stateless single-message behavior. */
  export const chat: (options?: BehaviorOptions) => Behavior;
  /** Create a memory-aware behavior. Reads scoped dialogue and saves successful replies by default. */
  export const assistant: (options?: AssistantOptions) => Behavior;
  /** Create a behavior that plans a goal and executes one bounded tool turn. Alias this import to also access the host agent. */
  export const agent: (options?: BehaviorOptions) => Behavior;
  /** Search 1–10 results (default 5) per question and answer with source links. */
  export const researcher: (options?: { count?: number }) => Behavior;
  /** Generate a draft and revise it 1–3 times (default 1). */
  export const reviewer: (options: { criteria: string; iterations?: number }) => Behavior;
  /** Request 1–8 distinct agent:<name> workers sequentially, then synthesize. Timeout per worker, 1–60 seconds. */
  export const supervisor: (options: { workers: readonly string[]; timeoutSeconds?: number }) => Behavior;
  /** Create a text handler routing to local handlers or approved contacts. */
  export const router: (options: RouteOptions) => TextHandler;
  /** Run a bounded model/tool exchange. A string includes effective instructions. An array provides the complete context. No inbox, delivery or memory operations. */
  export const turn: (input: string | readonly ChatMessage[], options?: LoopOptions) => TurnResult;
  /** Effective instructions, scoped history and current input within the history budget. */
  export const context: (msg: TextMessage, limit?: number) => ChatMessage[];
  /** Read recent dialogue without tool transcripts. */
  export const history: (msg: TextMessage, limit?: number) => ChatMessage[];
  /** Store the user text and final reply in the same partition as history. */
  export const remember: (msg: TextMessage, text: string) => import("./af").TurnRecord;
  /** Search the same session and sender partition as history. Requires a searchable dialogue store. */
  export const recall: (msg: TextMessage, limit?: number) => import("./af").TurnHit[];
  /** Draft a task plan without tools. */
  export const plan: (goal: string) => TurnResult;
  /** Request a worker payload. Host contact and timeout errors propagate. */
  export const delegate: (address: string, payload: Record<string, unknown>, timeoutSeconds?: number) => Record<string, unknown>;
  /** Register a named interval (seconds) or cron timer inside loop(). Pass the result to the timer handler. */
  export const schedule: (id: string, when: number | string, handler: EventHandler) => Schedule;
  /** Create a timer callback tracking the top search result. Set both destinations to enable channel.push. */
  export const monitor: (options: { query: string } & ({ channel?: ""; replyTo?: "" } | { channel: string; replyTo: string })) => EventHandler;
  /** Chain 1–16 prompts or functions, stopping on the first failed turn. */
  export const workflow: (input: string, steps: readonly (string | ((value: string) => string | TurnResult))[]) => TurnResult;
  /** Revise a draft against criteria in a tool-free turn. */
  export const evaluate: (draft: string, criteria: string) => TurnResult;
  /** Run 1–3 revision passes, stopping at the first failure. */
  export const review: (draft: string, criteria: string, iterations?: number) => TurnResult;
  /** Process at most 32 items sequentially. Exceptions stop the batch. */
  export const batch: <T, R>(items: readonly T[], process: (item: T, index: number) => R) => R[];
  /** Retry a tool-free model failure only, up to 3 attempts in total. */
  export const retry: (input: string, attempts?: number) => TurnResult;
}
