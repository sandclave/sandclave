package vm

// prelude defines the TypeScript/JS-facing capability surface on top of the
// native primitives (__af_op, __af_now, __af_mem_cap).
const prelude = `(function(global) {
  "use strict";

  // Soft allocation guards honoring vm.State.SetMemoryCap(capBytes).
  const origRepeat = String.prototype.repeat;
  String.prototype.repeat = function(count) {
    const cap = __af_mem_cap();
    if (cap > 0) {
      const n = Math.floor(Number(count));
      if (n > 0 && this.length > 0 && n * this.length > cap) {
        throw new RangeError("out of memory");
      }
    }
    return origRepeat.call(this, count);
  };

  const origJoin = Array.prototype.join;
  Array.prototype.join = function(sep) {
    const cap = __af_mem_cap();
    if (cap > 0 && this.length > 0) {
      const s = sep === undefined ? "," : String(sep);
      let total = Math.max(0, this.length - 1) * s.length;
      for (let i = 0; i < this.length; i++) {
        const item = this[i];
        if (item !== undefined && item !== null) {
          total += typeof item === "string" ? item.length : String(item).length;
        }
        if (total > cap) {
          throw new RangeError("out of memory");
        }
      }
    }
    return origJoin.call(this, sep);
  };

  // JSON convenience alias alongside standard global JSON.
  const json = {
    encode: function(v) {
      const out = JSON.stringify(v);
      if (out === undefined) {
        throw new TypeError("json: cannot encode " + typeof v);
      }
      return out;
    },
    decode: function(s) {
      if (typeof s !== "string") {
        throw new TypeError("json: expected string");
      }
      return JSON.parse(s);
    },
  };
  global.json = json;

  // Native primitive: __af_op(request_json) -> [response_json, ok]
  function op(req) {
    const res = __af_op(json.encode(req));
    const resp = res[0];
    const ok = res[1];
    if (!ok) {
      let msg = resp;
      try {
        const v = JSON.parse(resp);
        if (typeof v === "string") {
          msg = v;
        }
      } catch (_) {}
      throw new Error(String(msg));
    }
    return JSON.parse(resp);
  }

  function callOp(req) {
    return global.af.op(req);
  }

  const af = { op: op };
af.version = 2;
  global.af = af;

  const session = {
    inbox: function() { return callOp({ type: "inbox" }); },
    state: {
      set: function(key, value) {
        return callOp({ type: "session.state.set", key: key, value: value });
      },
      get: function(key) {
        return callOp({ type: "session.state.get", key: key });
      },
      delete: function(key) {
        return callOp({ type: "session.state.delete", key: key });
      },
      list: function() {
        return callOp({ type: "session.state.list" });
      },
    },
    send: function(text, opts) {
      const req = { type: "send", text: text };
      if (opts && opts.attachments) req.attachments = opts.attachments;
      callOp(req);
    },
    reply: function(t) {
      t = t || {};
      const req = {
        type: "reply",
        text: t.text,
        finish_reason: t.finish_reason,
        reasoning: t.reasoning !== undefined && t.reasoning !== null ? t.reasoning : t.thinking,
      };
      if (t.tool_calls && t.tool_calls.length > 0) req.tool_calls = t.tool_calls;
      if (t.usage) req.usage = t.usage;
      return callOp(req);
    },
    send_delta: function(text) {
      return callOp({ type: "send.delta", text: text });
    },
    push: function(channel, reply_to, text, opts) {
      const req = { type: "session.push", channel: channel, reply_to: reply_to, text: text };
      if (opts && opts.attachments) req.attachments = opts.attachments;
      return callOp(req);
    },
    push_user: function(uuid, text) {
      return callOp({ type: "session.push_user", address: "user:" + uuid, text: text });
    },
    skip: function(reason) {
      return callOp({
        type: "session.skip",
        text: reason !== undefined && reason !== null ? String(reason) : "",
      });
    },
    exit: function() {
      callOp({ type: "session.exit" });
    },
  };
  global.session = session;

  function mklog(level) {
    return function(msg) { callOp({ type: "log", level: level, msg: String(msg) }); };
  }
  global.log = {
    debug: mklog("debug"),
    info: mklog("info"),
    warn: mklog("warn"),
    error: mklog("error"),
  };

  global.time = {
    sleep: function(seconds) { callOp({ type: "sleep", seconds: seconds }); },
  };

  const agent = {
    info: function() { return callOp({ type: "agent.info" }); },
    config: function() { return callOp({ type: "agent.config" }); },
    send: function(address, payload) {
      return callOp({ type: "agent.send", address: address, payload: payload || {} });
    },
    request: function(address, payload, timeout) {
      return callOp({
        type: "agent.request",
        address: address,
        payload: payload || {},
        timeout: timeout !== undefined && timeout !== null ? timeout : 30,
      });
    },
    reply: function(request_id, payload) {
      return callOp({ type: "agent.reply", request: request_id, payload: payload || {} });
    },
    list: function() { return callOp({ type: "agent.list" }); },
    spawn: function(profile, spec) {
      return callOp({ type: "agent.spawn", profile: profile, spec: spec || {} });
    },
  };
  global.agent = agent;

  global.scheduler = {
    every: function(interval, _opts) {
      return callOp({ type: "scheduler.every", interval: interval });
    },
    after: function(delay, _opts) {
      return callOp({ type: "scheduler.after", delay: delay });
    },
    cron: function(expr, _opts) {
      return callOp({ type: "scheduler.cron", cron: expr });
    },
    cancel: function(timer_id) {
      return callOp({ type: "scheduler.cancel", timer_id: timer_id });
    },
  };

  const store = {
    put: function(table, key, value, opts) {
      opts = opts || {};
      return callOp({ type: "store.put", table: table, key: key, value: value, ttl: opts.ttl, vector: opts.vector });
    },
    get: function(table, key) {
      return callOp({ type: "store.get", table: table, key: key });
    },
    query: function(table, query) {
      const q = Object.assign({}, query || {}, { table: table });
      return callOp({ type: "store.query", query: q });
    },
    delete: function(table, key) {
      return callOp({ type: "store.delete", table: table, key: key });
    },
    scopes: function(table) {
      return callOp({ type: "store.scopes", table: table });
    },
  };
  global.store = store;

  global.user = {
    current: function() { return callOp({ type: "user.current" }); },
    usage: function() { return callOp({ type: "user.usage" }); },
    has_credential: function(service) {
      return callOp({ type: "user.has_credential", service: service });
    },
    get: function(id) { return callOp({ type: "user.get", user_id: id }); },
    list: function() { return callOp({ type: "user.list" }); },
  };

  function turnThreadPrefix(thread) {
    if (typeof thread === "string" && thread.length > 0) {
      return "turn:" + encodeURIComponent(thread) + ":";
    }
    return "turn:";
  }

  function cloneParts(parts, stripInlineMedia) {
    if (!Array.isArray(parts)) return undefined;
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (!p || typeof p !== "object") continue;
      const copy = {};
      const keys = Object.keys(p);
      for (let j = 0; j < keys.length; j++) {
        const k = keys[j];
        if (stripInlineMedia && k === "data") continue;
        copy[k] = p[k];
      }
      out.push(copy);
    }
    return out.length > 0 ? out : undefined;
  }

  function synthesizeTurnText(messages) {
    if (!Array.isArray(messages)) return "";
    const lines = [];
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (!m || typeof m !== "object") continue;
      if (m.role !== "user" && m.role !== "assistant") continue;
      if (typeof m.content === "string" && m.content.length > 0) {
        lines.push(m.content);
      }
      if (Array.isArray(m.parts)) {
        for (let j = 0; j < m.parts.length; j++) {
          const p = m.parts[j];
          if (p && p.type === "text" && typeof p.text === "string" && p.text.length > 0) {
            lines.push(p.text);
          }
        }
      }
    }
    return lines.join("\n");
  }

  function truncateStr(s, maxChars) {
    if (s.length <= maxChars) return s;
    return s.slice(0, maxChars) + "…[truncated]";
  }

  function sanitizeTurnMessages(messages, opts) {
    const toolsMode = (opts && opts.tools) || "truncate";
    const maxToolChars = opts && typeof opts.max_tool_chars === "number" && opts.max_tool_chars > 0
      ? Math.floor(opts.max_tool_chars)
      : 4000;
    const keepThinking = Boolean(opts && opts.keep_thinking === true);
    const stripInline = !(opts && opts.strip_inline_media === false);

    const out = [];
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      if (!m || typeof m !== "object" || typeof m.role !== "string") continue;
      if (toolsMode === "omit" && m.role === "tool") continue;

      const copy = { role: m.role };
      if (typeof m.content === "string") {
        copy.content = (toolsMode === "truncate" && m.role === "tool")
          ? truncateStr(m.content, maxToolChars)
          : m.content;
      }
      if (Array.isArray(m.parts)) {
        const cloned = cloneParts(m.parts, stripInline);
        if (cloned) copy.parts = cloned;
      }
      if (m.role === "assistant" && toolsMode !== "omit" && Array.isArray(m.tool_calls) && m.tool_calls.length > 0) {
        copy.tool_calls = m.tool_calls;
      }
      if (m.role === "tool") {
        if (typeof m.tool_call_id === "string" && m.tool_call_id.length > 0) {
          copy.tool_call_id = m.tool_call_id;
        }
        if (m.tool_result !== undefined && m.tool_result !== null) {
          if (toolsMode === "truncate") {
            const encoded = typeof m.tool_result === "string" ? m.tool_result : json.encode(m.tool_result);
            if (encoded.length > maxToolChars) {
              copy.content = truncateStr(encoded, maxToolChars);
            } else {
              copy.tool_result = m.tool_result;
            }
          } else {
            copy.tool_result = m.tool_result;
          }
        }
      }
      if (keepThinking && Array.isArray(m.thinking_blocks) && m.thinking_blocks.length > 0) {
        copy.thinking_blocks = m.thinking_blocks;
      }
      if (toolsMode === "omit" && m.role === "assistant") {
        const hasContent = typeof copy.content === "string" && copy.content.length > 0;
        const hasParts = Array.isArray(copy.parts) && copy.parts.length > 0;
        if (!hasContent && !hasParts) continue;
      }
      out.push(copy);
    }
    return out;
  }

  function normalizeTurn(input, opts) {
    if (!input || typeof input !== "object" || Array.isArray(input) || !Array.isArray(input.messages)) {
      throw new TypeError("memory turn requires a messages array");
    }
    const id = typeof input.id === "string" && input.id.length > 0
      ? input.id
      : Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
    const ts = typeof input.ts === "number" && Number.isFinite(input.ts) ? input.ts : Date.now();
    const messages = sanitizeTurnMessages(input.messages, opts);
    const text = typeof input.text === "string" && input.text.length > 0
      ? input.text
      : synthesizeTurnText(messages);

    const turn = {
      type: "turn",
      id: id,
      ts: ts,
      messages: messages,
      text: text,
    };
    if (typeof input.thread === "string" && input.thread.length > 0) {
      turn.thread = input.thread;
    }
    if (typeof input.channel === "string" && input.channel.length > 0) {
      turn.channel = input.channel;
    }
    if (typeof input.from === "string" && input.from.length > 0) {
      turn.from = input.from;
    }
    if (input.meta && typeof input.meta === "object" && !Array.isArray(input.meta)) {
      turn.meta = input.meta;
    }
    return turn;
  }

  function unwrapTurn(item) {
    if (!item || typeof item !== "object") return null;
    if (item.type === "turn" && Array.isArray(item.messages)) return item;
    if (item.turn && typeof item.turn === "object" && item.turn.type === "turn" && Array.isArray(item.turn.messages)) {
      return item.turn;
    }
    if (item.value && typeof item.value === "object" && item.value.type === "turn" && Array.isArray(item.value.messages)) {
      return item.value;
    }
    return null;
  }

  function compareTurnsChrono(a, b) {
    const ats = typeof a.ts === "number" && Number.isFinite(a.ts) ? a.ts : 0;
    const bts = typeof b.ts === "number" && Number.isFinite(b.ts) ? b.ts : 0;
    if (ats !== bts) return ats - bts;
    return String(a.id || "").localeCompare(String(b.id || ""));
  }

  function sanitizeToolExchanges(msgs) {
    const out = [];
    let i = 0;
    while (i < msgs.length) {
      const m = msgs[i];
      if (!m || typeof m !== "object") {
        i++;
        continue;
      }
      if (m.role === "tool") {
        i++;
        continue;
      }
      if (m.role === "assistant" && Array.isArray(m.tool_calls) && m.tool_calls.length > 0) {
        const want = Object.create(null);
        let wantCount = 0;
        for (let k = 0; k < m.tool_calls.length; k++) {
          const tc = m.tool_calls[k];
          if (tc && typeof tc.id === "string" && tc.id.length > 0) {
            want[tc.id] = true;
            wantCount++;
          }
        }
        const matchedTools = [];
        let j = i + 1;
        while (j < msgs.length && msgs[j] && msgs[j].role === "tool") {
          const tid = msgs[j].tool_call_id;
          if (wantCount === 0 || (typeof tid === "string" && want[tid])) {
            if (typeof tid === "string" && want[tid]) {
              delete want[tid];
              wantCount--;
            }
            matchedTools.push(msgs[j]);
          }
          j++;
        }
        if (wantCount === 0 && matchedTools.length > 0) {
          out.push(m);
          for (let t = 0; t < matchedTools.length; t++) out.push(matchedTools[t]);
        } else {
          const hasContent = typeof m.content === "string" && m.content.length > 0;
          const hasParts = Array.isArray(m.parts) && m.parts.length > 0;
          if (hasContent || hasParts) {
            const stripped = { role: "assistant" };
            if (hasContent) stripped.content = m.content;
            if (hasParts) stripped.parts = m.parts;
            out.push(stripped);
          }
        }
        i = j;
        continue;
      }
      out.push(m);
      i++;
    }
    return out;
  }

  function flattenTurnsToMessages(items, opts) {
    if (!Array.isArray(items)) return [];
    const includeTools = !(opts && opts.include_tools === false);
    const includeMedia = Boolean(opts && opts.include_media === true);
    const sortMode = (opts && opts.sort) || "preserve";

    const turns = [];
    for (let i = 0; i < items.length; i++) {
      const t = unwrapTurn(items[i]);
      if (t) turns.push(t);
    }
    if (sortMode === "chronological") {
      turns.sort(compareTurnsChrono);
    }

    const raw = [];
    for (let i = 0; i < turns.length; i++) {
      const msgs = turns[i].messages;
      for (let j = 0; j < msgs.length; j++) {
        const m = msgs[j];
        if (!m || typeof m !== "object" || typeof m.role !== "string") continue;
        if (!includeTools && m.role === "tool") continue;

        const copy = { role: m.role };
        if (typeof m.content === "string") copy.content = m.content;
        if (Array.isArray(m.parts)) {
          if (includeMedia) {
            copy.parts = m.parts;
          } else {
            const textParts = [];
            const labels = [];
            for (let pIdx = 0; pIdx < m.parts.length; pIdx++) {
              const p = m.parts[pIdx];
              if (!p || typeof p !== "object") continue;
              if (p.type === "text") {
                textParts.push(p);
              } else {
                labels.push("[" + (p.type || "attachment") + "]");
              }
            }
            if (textParts.length > 0) copy.parts = textParts;
            if ((!copy.content || copy.content.length === 0) && textParts.length === 0 && labels.length > 0) {
              copy.content = labels.join(" ");
            }
          }
        }
        if (includeTools) {
          if (m.role === "assistant" && Array.isArray(m.tool_calls) && m.tool_calls.length > 0) {
            copy.tool_calls = m.tool_calls;
          }
          if (m.role === "tool") {
            if (typeof m.tool_call_id === "string") copy.tool_call_id = m.tool_call_id;
            if (m.tool_result !== undefined) copy.tool_result = m.tool_result;
          }
        } else if (m.role === "assistant") {
          const hasContent = typeof copy.content === "string" && copy.content.length > 0;
          const hasParts = Array.isArray(copy.parts) && copy.parts.length > 0;
          if (!hasContent && !hasParts) continue;
        }
        if (Array.isArray(m.thinking_blocks) && m.thinking_blocks.length > 0) {
          copy.thinking_blocks = m.thinking_blocks;
        }
        raw.push(copy);
      }
    }
    return includeTools ? sanitizeToolExchanges(raw) : raw;
  }

  function writeMemoryRecord(record, opts, preNormalized) {
    let envelope = record;
    if (!preNormalized && record && typeof record === "object" && !Array.isArray(record) && record.type === "turn") {
      const normalized = normalizeTurn(record, opts);
      envelope = {};
      const keys = Object.keys(normalized);
      for (let i = 0; i < keys.length; i++) {
        envelope[keys[i]] = normalized[keys[i]];
      }
      if (record.ttl !== undefined) envelope.ttl = record.ttl;
      if (record.attachments !== undefined) envelope.attachments = record.attachments;
    }
    const targets = global.memory_routing_table(envelope) || [];
    const info = agent.info();
    const mem = (info && info.memory) || {};
    const embedModel = mem.embed_model;
    const stores = mem.stores || {};
    for (let i = 0; i < targets.length; i++) {
      const t = targets[i];
      const putOpts = { ttl: t.ttl };
      if (embedModel && embedModel !== "") {
        const s = stores[t.store];
        const canVector = Boolean(s && Array.isArray(s.features) && s.features.indexOf("vector") >= 0);
        if (canVector) {
          let text = t.value;
          if (text && typeof text === "object") {
            if (typeof text.text === "string" && text.text.length > 0) {
              text = text.text;
            } else if (Array.isArray(text.messages)) {
              text = synthesizeTurnText(text.messages);
            } else {
              text = json.encode(text);
            }
          }
          const atts = envelope && envelope.attachments;
          if (Array.isArray(atts) && atts.length > 0) {
            const parts = [];
            if (typeof text === "string" && text.length > 0) {
              parts.push(text);
            }
            for (let j = 0; j < atts.length; j++) {
              parts.push(atts[j]);
            }
            const r = global.llm.embed(parts, { model: embedModel, merged: true });
            if (r && Array.isArray(r.vectors) && r.vectors.length > 0) {
              putOpts.vector = r.vectors[0];
            }
          } else if (typeof text === "string" && text.length > 0) {
            const r = global.llm.embed([text], { model: embedModel });
            if (r && Array.isArray(r.vectors) && r.vectors.length > 0) {
              putOpts.vector = r.vectors[0];
            }
          }
        }
      }
      store.put(t.store, t.key, t.value, putOpts);
    }
    return true;
  }

  global.memory = {
    write: function(record, opts) {
      return writeMemoryRecord(record, opts);
    },
    recall: function(query, opts) {
      const info = agent.info();
      const recall = info && info.memory && info.memory.recall;
      if (recall === "plugin:semantic" && typeof global.memory_semantic_recall_handler === "function") {
        return global.memory_semantic_recall_handler(query, opts);
      }
      return global.memory_recall_handler(query, opts);
    },
    turns: {
      save: function(turn, opts) {
        if (!turn || typeof turn !== "object" || Array.isArray(turn)) {
          throw new TypeError("memory.turns.save requires a turn object");
        }
        const normalized = normalizeTurn(turn, opts);
        const envelope = {};
        const keys = Object.keys(normalized);
        for (let i = 0; i < keys.length; i++) {
          envelope[keys[i]] = normalized[keys[i]];
        }
        if (turn.ttl !== undefined) envelope.ttl = turn.ttl;
        if (turn.attachments !== undefined) envelope.attachments = turn.attachments;
        writeMemoryRecord(envelope, opts, true);
        return normalized;
      },
      recent: function(opts) {
        const o = opts || {};
        const storeName = o.store || "dialogue";
        const limit = typeof o.limit === "number" && o.limit > 0 ? Math.floor(o.limit) : 20;
        const prefix = turnThreadPrefix(o.thread);
        const records = global.memory.recall({ store: storeName, kind: "prefix", prefix: prefix, k: limit }) || [];
        const turns = [];
        for (let i = 0; i < records.length; i++) {
          const t = unwrapTurn(records[i]);
          if (t) turns.push(t);
        }
        turns.sort(compareTurnsChrono);
        return turns;
      },
      messages: function(opts) {
        const o = opts || {};
        const turns = global.memory.turns.recent(o);
        return flattenTurnsToMessages(turns, {
          include_tools: o.include_tools,
          include_media: o.include_media,
          sort: "preserve",
        });
      },
      search: function(query, opts) {
        const qText = String(query || "").trim();
        if (qText.length === 0) return [];
        const o = opts || {};
        const storeName = o.store || "dialogue";
        const k = typeof o.k === "number" && o.k > 0 ? Math.floor(o.k) : 6;
        const thread = typeof o.thread === "string" && o.thread.length > 0 ? o.thread : "";
        const fetchK = thread ? Math.min(200, Math.max(k * 6, 24)) : k;
        const recallOpts = {};
        if (o.model) recallOpts.model = o.model;
        if (o.rerank_model) recallOpts.rerank_model = o.rerank_model;
        const records = global.memory.recall(
          { store: storeName, kind: "text", text: qText, k: fetchK },
          recallOpts
        ) || [];
        const seen = Object.create(null);
        const hits = [];
        for (let i = 0; i < records.length; i++) {
          const rec = records[i];
          const turn = unwrapTurn(rec);
          if (!turn) continue;
          if (thread && turn.thread !== thread) continue;
          if (seen[turn.id]) continue;
          seen[turn.id] = true;
          const hit = { key: rec && rec.key ? rec.key : "", turn: turn };
          const meta = rec && rec.meta;
          if (meta && typeof meta === "object") {
            hit.meta = meta;
            if (typeof meta.rerank_score === "number") {
              hit.score = meta.rerank_score;
            } else if (typeof meta.score === "number") {
              hit.score = meta.score;
            }
          }
          hits.push(hit);
          if (hits.length >= k) break;
        }
        return hits;
      },
      to_messages: function(items, opts) {
        return flattenTurnsToMessages(items, opts);
      },
    },
  };

  function goToolsList() {
    return callOp({ type: "tools.list" });
  }
  function goToolsRun(name, args, opts) {
    const req = { type: "tools.run", tool: name, args: args || {} };
    if (opts && opts.idempotency_key) {
      req.idempotency_key = String(opts.idempotency_key);
    }
    return callOp(req);
  }

  const scriptToolEntries = [];
  let activeScriptTools = Object.create(null);
  let activeScriptOrder = [];
  let hasToolFactories = false;
  let factoriesResolvedOnce = false;

  function validateToolSpec(spec) {
    if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
      throw new TypeError("tool.def: spec must be an object");
    }
    if (typeof spec.name !== "string" || spec.name.length === 0) {
      throw new TypeError("tool.def: spec.name must be a non-empty string");
    }
    if (typeof spec.handler !== "function") {
      throw new TypeError("tool.def: spec.handler must be a function");
    }
    if (spec.params !== undefined && spec.params !== null && (typeof spec.params !== "object" || Array.isArray(spec.params))) {
      throw new TypeError("tool.def: spec.params must be a JSON-schema object");
    }
  }

  function upsertStaticToolEntry(spec) {
    for (let i = 0; i < scriptToolEntries.length; i++) {
      const e = scriptToolEntries[i];
      if (e.kind === "static" && e.spec.name === spec.name) {
        e.spec = spec;
        return;
      }
    }
    scriptToolEntries.push({ kind: "static", spec: spec });
  }

  function recordActiveTool(map, order, spec) {
    if (!Object.prototype.hasOwnProperty.call(map, spec.name)) {
      order.push(spec.name);
    }
    map[spec.name] = spec;
  }

  function resolveScriptTools(forceRecompute) {
    if (!hasToolFactories) {
      return;
    }
    if (!forceRecompute && factoriesResolvedOnce) {
      return;
    }
    const info = global.agent.info();
    const nextMap = Object.create(null);
    const nextOrder = [];
    for (let i = 0; i < scriptToolEntries.length; i++) {
      const entry = scriptToolEntries[i];
      if (entry.kind === "static") {
        recordActiveTool(nextMap, nextOrder, entry.spec);
        continue;
      }
      const produced = entry.fn(info);
      if (produced === null || produced === undefined) {
        continue;
      }
      if (Array.isArray(produced)) {
        for (let j = 0; j < produced.length; j++) {
          const item = produced[j];
          if (item === null || item === undefined) {
            continue;
          }
          validateToolSpec(item);
          recordActiveTool(nextMap, nextOrder, item);
        }
      } else {
        validateToolSpec(produced);
        recordActiveTool(nextMap, nextOrder, produced);
      }
    }
    activeScriptTools = nextMap;
    activeScriptOrder = nextOrder;
    factoriesResolvedOnce = true;
  }

  global.tool = {
    def: function(specOrFactory, check) {
      if (typeof specOrFactory === "function") {
        scriptToolEntries.push({ kind: "factory", fn: specOrFactory });
        hasToolFactories = true;
        factoriesResolvedOnce = false;
        return;
      }
      validateToolSpec(specOrFactory);
      // The opt-in set helper checks every static definition before registering any.
      if (check && check === global.tool["set"]) return Object.hasOwn(activeScriptTools, specOrFactory.name);
      upsertStaticToolEntry(specOrFactory);
      recordActiveTool(activeScriptTools, activeScriptOrder, specOrFactory);
    },
  };

  function toolOverrideParams(params, ovparams) {
    const base = params || { type: "object", properties: {} };
    if (!ovparams) {
      return base;
    }
    const out = Object.assign({}, base);
    const props = Object.assign({}, base.properties || {});
    const ovKeys = Object.keys(ovparams);
    for (let i = 0; i < ovKeys.length; i++) {
      const pname = ovKeys[i];
      const po = ovparams[pname];
      const declared = props[pname];
      if (po && po.description && declared && typeof declared === "object") {
        props[pname] = Object.assign({}, declared, { description: po.description });
      }
    }
    out.properties = props;
    return out;
  }

  function toolDeclared(names) {
    const req = { type: "tools.declared", tool_names: names };
    const standard = names.filter(name => activeScriptTools[name].standard === true);
    if (standard.length) req.standard_names = standard;
    return callOp(req) || {};
  }

  global.tools = {
    list: function() {
      resolveScriptTools(true);
      const names = activeScriptOrder.slice();
      const { visible = {}, overrides = {}, shell } = names.length ? toolDeclared(names) : {};

      const out = [];
      const nativeList = goToolsList() || [];
      for (let i = 0; i < nativeList.length; i++) {
        const def = nativeList[i];
        const f = def && def["function"];
        if (!(f && visible[f.name])) {
          out.push(def);
        }
      }
      for (let i = 0; i < names.length; i++) {
        const name = names[i];
        if (visible[name]) {
          const spec = activeScriptTools[name];
          const ov = overrides[name];
          let description = (ov && ov.description) || spec.description || "";
          let parameters = toolOverrideParams(spec.params, ov && ov.params);
          // Each tool can be offered independently. Do not mutate the registered
          // schema or copy shell defaults into unrelated, same-named script tools.
          if (shell && spec.standard === true && (name === "shell_exec" || name === "shell_start")) {
            if (!ov?.description) description += " " + shell.summary;
            if (shell.packages_disabled && parameters.properties?.packages && !ov?.params?.packages?.description) {
              parameters = toolOverrideParams(parameters, {packages: {description: "Omit this field. Package resolution is disabled."}});
            }
          }
          out.push({
            type: "function",
            "function": {
              name: name,
              description: description,
              parameters: parameters,
            },
          });
        }
      }
      return out;
    },
    run: function(name, args, opts) {
      resolveScriptTools(false);
      const spec = activeScriptTools[name];
      if (!spec) {
        return goToolsRun(name, args, opts);
      }
      const { visible = {} } = toolDeclared([name]);
      if (!visible[name]) {
        if (spec.standard === true) return { ok: false, tool: name, error: "Standard tool unavailable" };
        return goToolsRun(name, args, opts);
      }
      try {
        const res = spec.standard === true ? spec.handler(args || {}, opts) : spec.handler(args || {});
        if (res === undefined || res === null) {
          return { ok: true, tool: name };
        }
        return res;
      } catch (err) {
        return {
          ok: false,
          tool: name,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    },
  };

  function shellJob(kind, command, opts) {
    opts = opts || {};
    return callOp({
      type: kind,
      cmd: command,
      project: opts.project,
      environment: opts.environment,
      workdir: opts.workdir,
      env: opts.env,
      packages: opts.packages,
      timeout: opts.timeout,
    });
  }

  global.shell = {
    run: function(command, opts) { return shellJob("shell.run", command, opts); },
    start: function(command, opts) { return shellJob("shell.start", command, opts); },
    status: function(job_id) { return callOp({ type: "shell.status", job_id: job_id }); },
    cancel: function(job_id) { return callOp({ type: "shell.cancel", job_id: job_id }); },
    packages: function(opts) {
      opts = opts || {};
      return callOp({
        type: "shell.packages",
        action: opts.action || "list",
        packages: opts.packages,
        project: opts.project,
        verify: opts.verify,
        translate_apt: opts.translate_apt,
      });
    },
  };

  global.ssh = {
    spawn: function(opts) {
      opts = opts || {};
      return callOp({
        type: "ssh.spawn",
        workdir: opts.workdir,
        env: opts.env,
        host: opts.host,
        user: opts.user,
        password: opts.password,
        key_file: opts.key_file,
        volumes: opts.volumes,
        project: opts.project,
        ref: opts.ref,
        scratch_mount: opts.scratch_mount,
        shell_opts: opts.shell_opts,
      });
    },
    exec: function(handle_id, command, opts) {
      opts = opts || {};
      return callOp({ type: "ssh.exec", shell_handle: handle_id, cmd: command, timeout: opts.timeout });
    },
    read: function(handle_id, filepath) {
      return callOp({ type: "ssh.read", shell_handle: handle_id, path: filepath });
    },
    write: function(handle_id, filepath, content) {
      return callOp({ type: "ssh.write", shell_handle: handle_id, path: filepath, content: content });
    },
    close: function(handle_id) {
      return callOp({ type: "ssh.close", shell_handle: handle_id });
    },
  };

  const httpNS = {
    request: function(opts) {
      opts = opts || {};
      return callOp({
        type: "http.request",
        method: opts.method || "GET",
        url: opts.url,
        headers: opts.headers,
        body: opts.body,
        query_params: opts.query,
        json: opts.json,
        timeout: opts.timeout,
        auth: opts.auth,
        save_to: opts.save_to,
        idempotency_key: opts.idempotency_key,
      });
    },
    get: function(url, opts) {
      return httpNS.request(Object.assign({}, opts || {}, { method: "GET", url: url }));
    },
    post: function(url, body, opts) {
      return httpNS.request(Object.assign({}, opts || {}, { method: "POST", url: url, body: body }));
    },
  };
  global.http = httpNS;

  const WDAY = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  const MONTH = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
  ];

  function dateFields(t) {
    const d = new Date(Math.trunc(t) * 1000);
    const year = d.getUTCFullYear();
    const month = d.getUTCMonth() + 1;
    const day = d.getUTCDate();
    const hour = d.getUTCHours();
    const min = d.getUTCMinutes();
    const sec = d.getUTCSeconds();
    const dow = d.getUTCDay();
    const jan1 = Date.UTC(year, 0, 1);
    const cur = Date.UTC(year, month - 1, day);
    const yday = Math.floor((cur - jan1) / 86400000) + 1;
    return {
      year: year,
      month: month,
      day: day,
      hour: hour,
      min: min,
      sec: sec,
      wday: dow + 1,
      yday: yday,
      isdst: false,
    };
  }

  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  function pad3(n) { return (n < 10 ? "00" : n < 100 ? "0" : "") + n; }
  function pad4(n) {
    const s = String(n);
    if (s.length >= 4) return s;
    return ("0000" + s).slice(-4);
  }

  function strftime(f, t) {
    const dt = dateFields(t);
    return f.replace(/%([a-zA-Z%])/g, function(_, c) {
      if (c === "Y") return pad4(dt.year);
      if (c === "y") return pad2(dt.year % 100);
      if (c === "m") return pad2(dt.month);
      if (c === "d") return pad2(dt.day);
      if (c === "e") return (dt.day < 10 ? " " : "") + dt.day;
      if (c === "H") return pad2(dt.hour);
      if (c === "I") return pad2(((dt.hour + 11) % 12) + 1);
      if (c === "M") return pad2(dt.min);
      if (c === "S") return pad2(dt.sec);
      if (c === "p") return dt.hour < 12 ? "AM" : "PM";
      if (c === "A") return WDAY[dt.wday - 1];
      if (c === "a") return WDAY[dt.wday - 1].slice(0, 3);
      if (c === "B") return MONTH[dt.month - 1];
      if (c === "b") return MONTH[dt.month - 1].slice(0, 3);
      if (c === "j") return pad3(dt.yday);
      if (c === "w") return String(dt.wday - 1);
      if (c === "u") return String(dt.wday === 1 ? 7 : dt.wday - 1);
      if (c === "Z") return "UTC";
      if (c === "%") return "%";
      return "%" + c;
    });
  }

  global.os = {
    env: function(name) { return callOp({ type: "os.env", name: name }); },
    time: function() {
      if (arguments.length > 0) {
        throw new Error("os.time: takes no arguments (UTC Unix seconds)");
      }
      return __af_now();
    },
    date: function(format, t) {
      if (typeof format === "number" && t === undefined) {
        t = format;
        format = undefined;
      }
      if (t === undefined || t === null) {
        t = __af_now();
      }
      if (typeof t !== "number" || Number.isNaN(t)) {
        throw new TypeError("os.date: time must be a number (Unix seconds)");
      }
      if (format === undefined || format === null || format === "" || format === "*t" || format === "!*t") {
        return dateFields(t);
      }
      if (typeof format !== "string") {
        throw new TypeError("os.date: format must be a string");
      }
      if (format.charAt(0) === "!") format = format.slice(1);
      if (format === "*t") return dateFields(t);
      return strftime(format, t);
    },
  };

  global.runtime = {
    triggers: function() { return callOp({ type: "runtime.triggers" }); },
  };

  global.credential = {
    get: function(name) { return callOp({ type: "credential.get", cred_name: name }); },
  };

  global.search = {
    engines: function() {
      return callOp({ type: "search.engines" });
    },
    web: function(query, opts) {
      opts = opts || {};
      return callOp({
        type: "search.web",
        search_query: String(query === undefined || query === null ? "" : query),
        engine: opts.engine,
        count: opts.count,
        time_range: opts.time_range,
      });
    },
  };

  global.browser = {
    open: function(opts) {
      opts = opts || {};
      return callOp({
        type: "browser.open",
        url: opts.url,
        wait_until: opts.wait_until,
        timeout_ms: opts.timeout_ms,
        user_agent: opts.user_agent,
        viewport_width: opts.viewport_width,
        viewport_height: opts.viewport_height,
      });
    },
    goto: function(handle_id, url, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.goto",
        browser_handle: handle_id,
        url: url,
        wait_until: opts.wait_until,
        timeout_ms: opts.timeout_ms,
      });
    },
    click: function(handle_id, selector, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.click",
        browser_handle: handle_id,
        selector: selector,
        button: opts.button,
        click_count: opts.click_count,
        timeout_ms: opts.timeout_ms,
      });
    },
    fill: function(handle_id, selector, value, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.fill",
        browser_handle: handle_id,
        selector: selector,
        value: value === undefined || value === null ? "" : String(value),
        timeout_ms: opts.timeout_ms,
      });
    },
    type: function(handle_id, selector, text, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.type",
        browser_handle: handle_id,
        selector: selector,
        text: text === undefined || text === null ? "" : String(text),
        delay_ms: opts.delay_ms,
        timeout_ms: opts.timeout_ms,
      });
    },
    press: function(handle_id, selector, key, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.press",
        browser_handle: handle_id,
        selector: selector,
        key_name: key,
        timeout_ms: opts.timeout_ms,
      });
    },
    wait_for: function(handle_id, selector, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.wait_for",
        browser_handle: handle_id,
        selector: selector,
        state: opts.state,
        timeout_ms: opts.timeout_ms,
      });
    },
    content: function(handle_id, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.content",
        browser_handle: handle_id,
        mode: opts.mode,
        max_chars: opts.max_chars,
        save_to: opts.save_to,
      });
    },
    screenshot: function(handle_id, opts) {
      opts = opts || {};
      return callOp({
        type: "browser.screenshot",
        browser_handle: handle_id,
        full_page: opts.full_page,
        format: opts.format,
        save_to: opts.save_to,
        base64: opts.base64,
        timeout_ms: opts.timeout_ms,
      });
    },
    eval: function(handle_id, expression, arg) {
      return callOp({
        type: "browser.eval",
        browser_handle: handle_id,
        expression: expression,
        arg: arg,
      });
    },
    close: function(handle_id) {
      return callOp({
        type: "browser.close",
        browser_handle: handle_id,
      });
    },
  };

  global.mail = {
    imap_fetch: function(opts) {
      opts = opts || {};
      return callOp({
        type: "mail.imap.fetch",
        mail_host: opts.host,
        mail_port: opts.port,
        mail_user: opts.user,
        mailbox: opts.mailbox,
        unseen: opts.unseen,
        limit: opts.limit,
        auth: opts.auth,
      });
    },
    smtp_send: function(opts) {
      opts = opts || {};
      return callOp({
        type: "mail.smtp.send",
        mail_host: opts.host,
        mail_port: opts.port,
        mail_user: opts.user,
        mail_from: opts.from,
        mail_to: opts.to,
        subject: opts.subject,
        text_body: opts.text_body !== undefined && opts.text_body !== null ? opts.text_body : opts.body,
        auth: opts.auth,
      });
    },
  };

  function normToolChoice(v) {
    if (v && typeof v === "object") {
      const name = v.name || (v["function"] && v["function"].name);
      if (typeof name === "string" && name !== "") {
        return "function:" + name;
      }
      throw new TypeError('tool_choice: an object must name a function, e.g. { name: "lookup" }');
    }
    return v;
  }

  function normStop(v) {
    if (typeof v === "string") return [v];
    if (Array.isArray(v) && v.length === 0) return undefined;
    return v;
  }

  function withOpts(req, opts) {
    if (opts && typeof opts === "object") {
      const keys = Object.keys(opts);
      for (let i = 0; i < keys.length; i++) {
        req[keys[i]] = opts[keys[i]];
      }
    }
    req.tool_choice = normToolChoice(req.tool_choice);
    req.stop = normStop(req.stop);
    return req;
  }

  global.llm = {
    chat: function(messages, opts) {
      return callOp(withOpts({ type: "llm.chat", messages: messages }, opts));
    },
    forward: function(opts) {
      const req = { type: "llm.forward" };
      if (opts) {
        req.model = opts.model;
        req.messages = opts.messages;
        req.prepend = opts.prepend;
        req.append = opts.append;
        req.tools = opts.tools;
        req.max_tokens_cap = opts.max_tokens_cap;
        const p = opts.params || {};
        req.temperature = p.temperature;
        req.max_tokens = p.max_tokens;
        req.top_p = p.top_p;
        req.stop = normStop(p.stop);
        req.seed = p.seed;
        req.response_format = p.response_format;
        req.parallel_tool_calls = p.parallel_tool_calls;
        req.tool_choice = normToolChoice(p.tool_choice);
        req.thinking = p.thinking;
      }
      return callOp(req);
    },
    embed: function(inputs, opts) {
      const arr = Array.isArray(inputs) ? inputs : [inputs];
      const parts = [];
      for (let i = 0; i < arr.length; i++) {
        const item = arr[i];
        if (typeof item === "string") {
          parts.push({ type: "text", text: item });
        } else if (item && typeof item === "object") {
          parts.push(item);
        }
      }
      return callOp(withOpts({ type: "llm.embed", inputs: parts }, opts));
    },
    rerank: function(query, documents, opts) {
      return callOp(withOpts({ type: "llm.rerank", text: query, documents: documents }, opts));
    },
    decide: function(input, questions, opts) {
      function isMediaPart(v) {
        return v && typeof v === "object" && !Array.isArray(v) &&
          (v.type === "text" || v.type === "image" || v.type === "audio" || v.type === "video" || v.type === "file");
      }
      const req = { type: "llm.decide", questions: questions };
      if (isMediaPart(input)) {
        req.inputs = [input];
      } else if (Array.isArray(input) && input.length > 0 && input.every(isMediaPart)) {
        req.inputs = input;
      } else {
        req.decision_input = input;
      }
      return callOp(withOpts(req, opts));
    },
    stream: function(messages, opts) {
      const h = callOp(withOpts({ type: "llm.stream.open", messages: messages }, opts));
      let done = false;
      function close() {
        if (done) return;
        done = true;
        callOp({ type: "llm.stream.close", stream: h.id });
      }
      const iter = {
        close: close,
        next: function() {
          if (done) return { value: undefined, done: true };
          const r = callOp({ type: "llm.stream.next", stream: h.id });
          if (r && r.done) {
            close();
            return { value: undefined, done: true };
          }
          return { value: r && r.delta, done: false };
        },
        return: function() {
          close();
          return { value: undefined, done: true };
        },
      };
      iter[Symbol.iterator] = function() { return iter; };
      return iter;
    },
  };

  global.chat = global.openai = {
    request: function() { return callOp({ type: "openai.request" }); },
  };

  global.files = {
    put: function(project, path, content, opts) {
      opts = opts || {};
      const req = { type: "files.put", project: project, path: path };
      if (content && typeof content === "object") {
        req.data = content.data;
        req.handle = content.handle;
        req.mime = content.mime || opts.mime;
      } else {
        req.content = content;
        req.mime = opts.mime;
      }
      return callOp(req);
    },
    meta: function(project, path) {
      return callOp({ type: "files.meta", project: project, path: path });
    },
    read: function(project, path, opts) {
      opts = opts || {};
      return callOp({
        type: "files.read",
        project: project,
        path: path,
        start_line: opts.start_line,
        end_line: opts.end_line,
        limit: opts.limit,
        max_bytes: opts.max_bytes,
      });
    },
    grep: function(project, pattern, opts) {
      opts = opts || {};
      return callOp({
        type: "files.grep",
        project: project,
        pattern: pattern,
        path: opts.prefix || "",
        regex: opts.regex,
        ignore_case: opts.ignore_case,
        max_matches: opts.max_matches,
        context_lines: opts.context_lines,
      });
    },
    patch: function(project, path, patch, opts) {
      opts = opts || {};
      const req = { type: "files.patch", project: project, path: path };
      if (Array.isArray(patch)) {
        req.edits = patch;
        req.expected_revision = opts.expected_revision;
      } else if (patch && typeof patch === "object") {
        if (Array.isArray(patch.edits)) {
          req.edits = patch.edits;
        } else {
          req.old_text = patch.old_text;
          req.new_text = patch.new_text;
          req.replace_all = patch.replace_all;
        }
        req.expected_revision = patch.expected_revision != null ? patch.expected_revision : opts.expected_revision;
      }
      return callOp(req);
    },
    list: function(project, prefix) {
      return callOp({ type: "files.list", project: project, path: prefix || "" });
    },
    projects: function() {
      return callOp({ type: "files.projects" });
    },
    delete: function(project, path) {
      return callOp({ type: "files.delete", project: project, path: path });
    },
    commit: function(project, opts) {
      opts = opts || {};
      return callOp({ type: "files.commit", project: project, ref: opts.ref, commit_msg: opts.message });
    },
    checkout: function(project, ref) {
      return callOp({ type: "files.checkout", project: project, ref: ref });
    },
    scratch: {
      put: function(name, content, opts) {
        opts = opts || {};
        const req = { type: "files.scratch.put", path: name };
        if (content && typeof content === "object") {
          req.data = content.data;
          req.handle = content.handle;
          req.mime = content.mime || opts.mime;
        } else {
          req.content = content;
          req.mime = opts.mime;
        }
        return callOp(req);
      },
      meta: function(name) {
        return callOp({ type: "files.scratch.meta", path: name });
      },
      read: function(name, opts) {
        opts = opts || {};
        return callOp({
          type: "files.scratch.read",
          path: name,
          start_line: opts.start_line,
          end_line: opts.end_line,
          limit: opts.limit,
          max_bytes: opts.max_bytes,
        });
      },
      grep: function(pattern, opts) {
        opts = opts || {};
        return callOp({
          type: "files.scratch.grep",
          pattern: pattern,
          path: opts.prefix || "",
          regex: opts.regex,
          ignore_case: opts.ignore_case,
          max_matches: opts.max_matches,
          context_lines: opts.context_lines,
        });
      },
      patch: function(name, patch, opts) {
        opts = opts || {};
        const req = { type: "files.scratch.patch", path: name };
        if (Array.isArray(patch)) {
          req.edits = patch;
          req.expected_revision = opts.expected_revision;
        } else if (patch && typeof patch === "object") {
          if (Array.isArray(patch.edits)) {
            req.edits = patch.edits;
          } else {
            req.old_text = patch.old_text;
            req.new_text = patch.new_text;
            req.replace_all = patch.replace_all;
          }
          req.expected_revision = patch.expected_revision != null ? patch.expected_revision : opts.expected_revision;
        }
        return callOp(req);
      },
      list: function() {
        return callOp({ type: "files.scratch.list" });
      },
    },
  };
})(globalThis);
`

// LoadBase installs the TypeScript/JS prelude into the state.
func (s *State) LoadBase() error {
	return s.Eval("@prelude", prelude)
}
