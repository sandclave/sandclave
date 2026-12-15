// Also used verbatim inside detached tools. No package-local dependencies.
function makeStandardTool(spec: any, invoke: any, options: any = {}) {
  function check(schema: any, value: any, path: string) {
    function invalid(reason: string): never {
      throw new TypeError(path + ": " + reason);
    }
    if (schema.type === "object") {
      if (!value || typeof value !== "object" || Array.isArray(value)) invalid("expected object");
      const properties = schema.properties || {};
      for (const key of schema.required || []) {
        if (!Object.hasOwn(value, key)) invalid("missing " + key);
      }
      for (const key of Object.keys(value)) {
        const field = Object.hasOwn(properties, key) ? properties[key] : schema.additionalProperties;
        if (field === false) invalid("unexpected " + key);
        if (field) check(field, value[key], path + "." + key);
      }
    } else if (schema.type === "array") {
      if (!Array.isArray(value) || value.length < (schema.minItems || 0)) invalid("invalid array");
      value.forEach((item: any, i: number) => check(schema.items, item, path + "[" + i + "]"));
    } else if (schema.type === "integer" ? !Number.isSafeInteger(value) : typeof value !== schema.type) {
      invalid("expected " + schema.type);
    }
    if (typeof value === "number" && (!Number.isFinite(value) || value < schema.minimum || value > schema.maximum)) invalid("out of range");
    if (typeof value === "string" && value.length < schema.minLength) invalid("empty string");
    if (schema.enum && !schema.enum.includes(value)) invalid("unsupported value");
  }

  const original = spec.params;
  const defaults = options.defaults === undefined ? {} : options.defaults;
  const fixed = options.fixed === undefined ? {} : options.fixed;
  const partial = { ...original, required: [] };
  check(partial, defaults, "defaults");
  check(partial, fixed, "fixed");
  if (options.requireRevision !== undefined) {
    if (typeof options.requireRevision !== "boolean" || !original.properties.expected_revision) {
      throw new TypeError("requireRevision is only supported on patches");
    }
    if (options.requireRevision) {
      if (Object.hasOwn(defaults, "expected_revision")) throw new Error("Cannot default a required revision");
      original.required.push("expected_revision");
    }
  }
  const params = JSON.parse(JSON.stringify(original));
  for (const key of Object.keys(defaults)) {
    if (Object.hasOwn(fixed, key)) throw new Error("Both default and fixed: " + key);
    params.properties[key].default = defaults[key];
  }
  for (const key of Object.keys(fixed)) delete params.properties[key];
  params.required = params.required.filter((k: string) => !Object.hasOwn(defaults, k) && !Object.hasOwn(fixed, k));
  if (options.description !== undefined && typeof options.description !== "string") throw new TypeError("Invalid description");
  return {
    ...spec,
    standard: true,
    description: options.description ?? spec.description,
    params,
    handler(args: Record<string, unknown>, run?: any) {
      check(params, args, spec.name);
      const a = { ...defaults, ...args, ...fixed };
      check(original, a, spec.name);
      for (const key of ["workspace", "path", "name", "command", "handle"]) {
        if (typeof a[key] === "string" && !a[key].trim()) throw new Error("Blank " + key);
      }
      if (original.properties.content && original.properties.handle &&
          ["content", "data", "handle"].filter(k => Object.hasOwn(a, k)).length !== 1) {
        throw new Error("Provide exactly one of content, data or handle");
      }
      return invoke(a, run);
    },
  };
}
