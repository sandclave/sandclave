// af-prelude-version: 2

type Incoming = ReturnType<typeof session.inbox>;

export function isUserText(
  m: Incoming,
): m is Incoming & { type: "user"; text: string } {
  return m.type === "user" && typeof m.text === "string" && m.text.length > 0;
}

export function isAgentRequest(
  m: Incoming,
): m is Incoming & {
  type: "agent";
  provenance: NonNullable<Incoming["provenance"]> & { request_id: string };
  payload: Record<string, unknown>;
} {
  return (
    m.type === "agent" &&
    typeof m.provenance?.request_id === "string" &&
    m.provenance.request_id.length > 0 &&
    m.payload !== undefined &&
    m.payload !== null
  );
}

export function isShellResult(
  m: Incoming,
): m is Incoming & {
  type: "shell.result";
  payload: { id: string; state: string; exit_code: number; timed_out: boolean };
} {
  return (
    m.type === "shell.result" &&
    typeof m.payload?.id === "string" &&
    typeof m.payload?.state === "string"
  );
}

export function createStateStore<T>(
  key: string,
  version: number,
  validate: (raw: unknown) => raw is T,
  fallback: () => T,
): { load: () => T; save: (value: T) => boolean } {
  return {
    load(): T {
      const raw = session.state.get<{ v?: number; data?: unknown }>(key);
      if (!raw || raw.v !== version || !validate(raw.data)) {
        return fallback();
      }
      return raw.data;
    },
    save(value: T): boolean {
      return session.state.set(key, { v: version, data: value });
    },
  };
}

export type PropKind = "string" | "number" | "boolean";

type PropMap = { string: string; number: number; boolean: boolean };

export type TypedArgs<S extends Record<string, { type: PropKind; required?: boolean }>> = {
  [K in keyof S]: PropMap[S[K]["type"]] | undefined;
};

type ToolDefSpec = {
  name: string;
  description?: string;
  params?: Record<string, unknown>;
  handler(args: Record<string, unknown>): unknown;
};

export function defineTypedTool<
  S extends Record<string, { type: PropKind; description: string; required?: boolean }>,
>(spec: {
  name: string;
  description: string;
  schema: S;
  handler: (args: TypedArgs<S>) => unknown;
}): ToolDefSpec {
  const properties: Record<string, { type: PropKind; description: string }> = {};
  const required: string[] = [];
  for (const key of Object.keys(spec.schema)) {
    const field = spec.schema[key];
    properties[key] = { type: field.type, description: field.description };
    if (field.required) required.push(key);
  }
  return {
    name: spec.name,
    description: spec.description,
    params: { type: "object", properties, required },
    handler(raw: Record<string, unknown>) {
      const typed = {} as Record<string, unknown>;
      for (const key of Object.keys(spec.schema)) {
        const field = spec.schema[key];
        const v = raw[key];
        if (v === undefined || v === null) {
          if (field.required) {
            return { ok: false, error: `missing required argument: ${key}` };
          }
          continue;
        }
        if (typeof v !== field.type) {
          return { ok: false, error: `argument ${key} must be ${field.type}` };
        }
        typed[key] = v;
      }
      return spec.handler(typed as TypedArgs<S>);
    },
  };
}
