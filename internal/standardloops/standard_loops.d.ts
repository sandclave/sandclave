declare module "sandclave:loops/v1" {
  export interface LoopOptions {
    tools?: readonly string[];
    maxToolRounds?: number;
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
    readonly chat: (options?: LoopOptions) => void;
    readonly turn: (input: string, options?: LoopOptions) => TurnResult;
  };
}
