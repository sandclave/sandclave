declare module "sandclave:loops/v1" {
  export interface LoopOptions {
    /** Exact model-facing tool names. Omit or pass [] to skip discovery and tool use. */
    tools?: readonly string[];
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
  };
}
