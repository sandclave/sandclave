#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "quickjs.h"

/* Host imports provided by wazero ("af_host" module) */
__attribute__((import_module("af_host"), import_name("should_interrupt")))
extern int32_t af_should_interrupt(void);

__attribute__((import_module("af_host"), import_name("now_unix")))
extern int64_t af_now_unix(void);

__attribute__((import_module("af_host"), import_name("mem_cap")))
extern int64_t af_mem_cap(void);

__attribute__((import_module("af_host"), import_name("host_op")))
extern int32_t af_host_op(uint32_t req_ptr, uint32_t req_len,
                          uint32_t out_resp_ptr_ptr, uint32_t out_resp_len_ptr,
                          uint32_t out_ok_ptr);

__attribute__((import_module("af_host"), import_name("host_call")))
extern int32_t af_host_call(uint32_t kind, uint32_t arg_ptr, uint32_t arg_len,
                            uint32_t out_resp_ptr_ptr, uint32_t out_resp_len_ptr);

static JSRuntime *g_rt = NULL;
static JSContext *g_ctx = NULL;
static char *g_result = NULL;
static uint32_t g_result_len = 0;
static int32_t g_is_error = 0;

static void set_result(const char *data, size_t len, int32_t is_error) {
    if (g_result != NULL) {
        free(g_result);
        g_result = NULL;
    }
    g_result_len = (uint32_t)len;
    g_is_error = is_error;
    if (len > 0 && data != NULL) {
        g_result = (char *)malloc(len);
        if (g_result != NULL) {
            memcpy(g_result, data, len);
        } else {
            g_result_len = 0;
        }
    }
}

static int interrupt_handler(JSContext *ctx, void *opaque) {
    (void)ctx;
    (void)opaque;
    return af_should_interrupt() != 0;
}

static void store_exception(JSContext *ctx) {
    JSValue exc = JS_GetException(ctx);
    if (JS_IsError(exc)) {
        const char *msg = JS_ToCString(ctx, exc);
        JSValue stack_val = JS_GetPropertyStr(ctx, exc, "stack");
        const char *stack = NULL;
        if (JS_IsString(stack_val)) {
            stack = JS_ToCString(ctx, stack_val);
        }
        if (msg != NULL && stack != NULL && stack[0] != '\0') {
            size_t mlen = strlen(msg);
            size_t slen = strlen(stack);
            char *buf = (char *)malloc(mlen + 1 + slen);
            if (buf != NULL) {
                memcpy(buf, msg, mlen);
                buf[mlen] = '\n';
                memcpy(buf + mlen + 1, stack, slen);
                set_result(buf, mlen + 1 + slen, 1);
                free(buf);
            } else {
                set_result(msg, mlen, 1);
            }
        } else if (msg != NULL) {
            set_result(msg, strlen(msg), 1);
        } else {
            const char *fb = "Error";
            set_result(fb, strlen(fb), 1);
        }
        if (stack != NULL) {
            JS_FreeCString(ctx, stack);
        }
        JS_FreeValue(ctx, stack_val);
        if (msg != NULL) {
            JS_FreeCString(ctx, msg);
        }
    } else if (JS_IsObject(exc)) {
        JSValue jval = JS_JSONStringify(ctx, exc, JS_UNDEFINED, JS_UNDEFINED);
        if (!JS_IsException(jval) && JS_IsString(jval)) {
            size_t jlen = 0;
            const char *jstr = JS_ToCStringLen(ctx, &jlen, jval);
            if (jstr != NULL) {
                const char *prefix = "(non-string error: object ";
                const char *suffix = ")";
                size_t plen = strlen(prefix);
                size_t slen = strlen(suffix);
                char *buf = (char *)malloc(plen + jlen + slen);
                if (buf != NULL) {
                    memcpy(buf, prefix, plen);
                    memcpy(buf + plen, jstr, jlen);
                    memcpy(buf + plen + jlen, suffix, slen);
                    set_result(buf, plen + jlen + slen, 1);
                    free(buf);
                } else {
                    const char *fb = "(non-string error: object)";
                    set_result(fb, strlen(fb), 1);
                }
                JS_FreeCString(ctx, jstr);
            } else {
                const char *fb = "(non-string error: object)";
                set_result(fb, strlen(fb), 1);
            }
        } else {
            if (JS_IsException(jval)) {
                JSValue ignored = JS_GetException(ctx);
                JS_FreeValue(ctx, ignored);
            }
            const char *fb = "(non-string error: object)";
            set_result(fb, strlen(fb), 1);
        }
        JS_FreeValue(ctx, jval);
    } else {
        size_t elen = 0;
        const char *estr = JS_ToCStringLen(ctx, &elen, exc);
        if (estr != NULL) {
            set_result(estr, elen, 1);
            JS_FreeCString(ctx, estr);
        } else {
            const char *fb = "(unknown error)";
            set_result(fb, strlen(fb), 1);
        }
    }
    JS_FreeValue(ctx, exc);
}

static int32_t store_json_result(JSContext *ctx, JSValue val) {
    if (JS_IsException(val)) {
        store_exception(ctx);
        return 1;
    }
    if (JS_IsUndefined(val) || JS_IsNull(val)) {
        set_result("", 0, 0);
        JS_FreeValue(ctx, val);
        return 0;
    }
    JSValue s = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
    JS_FreeValue(ctx, val);
    if (JS_IsException(s)) {
        store_exception(ctx);
        return 1;
    }
    if (JS_IsUndefined(s)) {
        set_result("", 0, 0);
        return 0;
    }
    size_t slen = 0;
    const char *cstr = JS_ToCStringLen(ctx, &slen, s);
    if (cstr == NULL) {
        JS_FreeValue(ctx, s);
        store_exception(ctx);
        return 1;
    }
    set_result(cstr, slen, 0);
    JS_FreeCString(ctx, cstr);
    JS_FreeValue(ctx, s);
    return 0;
}

static JSValue js_af_now(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    return JS_NewInt64(ctx, af_now_unix());
}

static JSValue js_af_mem_cap(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    (void)argc;
    (void)argv;
    return JS_NewInt64(ctx, af_mem_cap());
}

static JSValue js_af_op(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    const char *req_cstr = NULL;
    size_t req_len = 0;
    if (argc > 0 && !JS_IsUndefined(argv[0]) && !JS_IsNull(argv[0])) {
        req_cstr = JS_ToCStringLen(ctx, &req_len, argv[0]);
        if (req_cstr == NULL) {
            return JS_EXCEPTION;
        }
    }

    uint32_t resp_ptr = 0;
    uint32_t resp_len = 0;
    int32_t ok_flag = 0;
    int32_t rc = af_host_op((uint32_t)(uintptr_t)(req_cstr ? req_cstr : ""),
                            (uint32_t)req_len,
                            (uint32_t)(uintptr_t)&resp_ptr,
                            (uint32_t)(uintptr_t)&resp_len,
                            (uint32_t)(uintptr_t)&ok_flag);
    if (req_cstr != NULL) {
        JS_FreeCString(ctx, req_cstr);
    }

    char *resp_buf = (char *)(uintptr_t)resp_ptr;
    if (rc == 0) {
        JSValue arr = JS_NewArray(ctx);
        if (JS_IsException(arr)) {
            if (resp_buf) free(resp_buf);
            return JS_EXCEPTION;
        }
        JSValue s = JS_NewStringLen(ctx, resp_buf ? resp_buf : "", resp_len);
        if (resp_buf) free(resp_buf);
        if (JS_IsException(s)) {
            JS_FreeValue(ctx, arr);
            return JS_EXCEPTION;
        }
        JS_DefinePropertyValueUint32(ctx, arr, 0, s, JS_PROP_C_W_E);
        JS_DefinePropertyValueUint32(ctx, arr, 1, JS_NewBool(ctx, ok_flag != 0), JS_PROP_C_W_E);
        return arr;
    }

    if (rc == 1) {
        JSValue err = JS_ThrowPlainError(ctx, "%.*s", (int)resp_len, resp_buf ? resp_buf : "");
        if (resp_buf) free(resp_buf);
        return err;
    }
    if (rc == 2) {
        JSValue err = JS_ThrowRangeError(ctx, "%.*s", (int)resp_len, resp_buf ? resp_buf : "");
        if (resp_buf) free(resp_buf);
        return err;
    }

    /* rc == 3 (or other): uncatchable vm state close */
    if (resp_buf) free(resp_buf);
    JSValue err_obj = JS_NewError(ctx);
    if (!JS_IsException(err_obj)) {
        JS_SetPropertyStr(ctx, err_obj, "message", JS_NewString(ctx, "vm state closed"));
        JS_SetUncatchableError(ctx, err_obj);
        return JS_Throw(ctx, err_obj);
    }
    return JS_EXCEPTION;
}

static JSValue js_af_host_call(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    int32_t kind = 0;
    if (argc > 0 && JS_ToInt32(ctx, &kind, argv[0]) != 0) {
        return JS_EXCEPTION;
    }
    const char *arg_cstr = NULL;
    size_t arg_len = 0;
    if (argc > 1 && !JS_IsUndefined(argv[1]) && !JS_IsNull(argv[1])) {
        arg_cstr = JS_ToCStringLen(ctx, &arg_len, argv[1]);
        if (arg_cstr == NULL) {
            return JS_EXCEPTION;
        }
    }

    uint32_t resp_ptr = 0;
    uint32_t resp_len = 0;
    int32_t rc = af_host_call((uint32_t)kind,
                              (uint32_t)(uintptr_t)(arg_cstr ? arg_cstr : ""),
                              (uint32_t)arg_len,
                              (uint32_t)(uintptr_t)&resp_ptr,
                              (uint32_t)(uintptr_t)&resp_len);
    if (arg_cstr != NULL) {
        JS_FreeCString(ctx, arg_cstr);
    }

    char *resp_buf = (char *)(uintptr_t)resp_ptr;
    if (rc == 0) {
        if (resp_buf == NULL) {
            return JS_UNDEFINED;
        }
        JSValue s = JS_NewStringLen(ctx, resp_buf, resp_len);
        free(resp_buf);
        return s;
    }

    JSValue err = JS_ThrowPlainError(ctx, "%.*s", (int)resp_len, resp_buf ? resp_buf : "host call failed");
    if (resp_buf) free(resp_buf);
    return err;
}

static JSValue lookup_callable(JSContext *ctx, const char *fn_name) {
    JSValue global = JS_GetGlobalObject(ctx);

    JSValue v = JS_GetPropertyStr(ctx, global, fn_name);
    if (JS_IsFunction(ctx, v)) {
        JS_FreeValue(ctx, global);
        return v;
    }
    JS_FreeValue(ctx, v);

    /* Check module.exports[fn] and module.exports.default[fn] */
    JSValue mod = JS_GetPropertyStr(ctx, global, "module");
    if (JS_IsObject(mod)) {
        JSValue mod_exp = JS_GetPropertyStr(ctx, mod, "exports");
        if (JS_IsObject(mod_exp)) {
            JSValue f = JS_GetPropertyStr(ctx, mod_exp, fn_name);
            if (JS_IsFunction(ctx, f)) {
                JS_FreeValue(ctx, mod_exp);
                JS_FreeValue(ctx, mod);
                JS_FreeValue(ctx, global);
                return f;
            }
            JS_FreeValue(ctx, f);

            JSValue def = JS_GetPropertyStr(ctx, mod_exp, "default");
            if (JS_IsObject(def)) {
                JSValue df = JS_GetPropertyStr(ctx, def, fn_name);
                if (JS_IsFunction(ctx, df)) {
                    JS_FreeValue(ctx, def);
                    JS_FreeValue(ctx, mod_exp);
                    JS_FreeValue(ctx, mod);
                    JS_FreeValue(ctx, global);
                    return df;
                }
                JS_FreeValue(ctx, df);
            }
            JS_FreeValue(ctx, def);
        }
        JS_FreeValue(ctx, mod_exp);
    }
    JS_FreeValue(ctx, mod);

    /* Check exports[fn] and exports.default[fn] */
    JSValue exp = JS_GetPropertyStr(ctx, global, "exports");
    if (JS_IsObject(exp)) {
        JSValue f = JS_GetPropertyStr(ctx, exp, fn_name);
        if (JS_IsFunction(ctx, f)) {
            JS_FreeValue(ctx, exp);
            JS_FreeValue(ctx, global);
            return f;
        }
        JS_FreeValue(ctx, f);

        JSValue def = JS_GetPropertyStr(ctx, exp, "default");
        if (JS_IsObject(def)) {
            JSValue df = JS_GetPropertyStr(ctx, def, fn_name);
            if (JS_IsFunction(ctx, df)) {
                JS_FreeValue(ctx, def);
                JS_FreeValue(ctx, exp);
                JS_FreeValue(ctx, global);
                return df;
            }
            JS_FreeValue(ctx, df);
        }
        JS_FreeValue(ctx, def);
    }
    JS_FreeValue(ctx, exp);

    JS_FreeValue(ctx, global);
    return JS_UNDEFINED;
}

__attribute__((export_name("qjs_alloc")))
uint32_t qjs_alloc(uint32_t size) {
    void *p = malloc(size > 0 ? (size_t)size : 1);
    return (uint32_t)(uintptr_t)p;
}

__attribute__((export_name("qjs_free")))
void qjs_free(uint32_t ptr) {
    if (ptr != 0) {
        free((void *)(uintptr_t)ptr);
    }
}

__attribute__((export_name("qjs_init")))
int32_t qjs_init(uint32_t mem_limit, uint32_t max_stack) {
    if (g_ctx != NULL) {
        JS_FreeContext(g_ctx);
        g_ctx = NULL;
    }
    if (g_rt != NULL) {
        JS_FreeRuntime(g_rt);
        g_rt = NULL;
    }

    g_rt = JS_NewRuntime();
    if (g_rt == NULL) {
        return 1;
    }
    JS_SetInterruptHandler(g_rt, interrupt_handler, NULL);
    if (mem_limit > 0) {
        JS_SetMemoryLimit(g_rt, (size_t)mem_limit);
    }
    JS_SetMaxStackSize(g_rt, max_stack > 0 ? (size_t)max_stack : (size_t)(256 * 1024));

    g_ctx = JS_NewContext(g_rt);
    if (g_ctx == NULL) {
        JS_FreeRuntime(g_rt);
        g_rt = NULL;
        return 1;
    }

    JSValue global = JS_GetGlobalObject(g_ctx);
    JS_SetPropertyStr(g_ctx, global, "__af_now", JS_NewCFunction(g_ctx, js_af_now, "__af_now", 0));
    JS_SetPropertyStr(g_ctx, global, "__af_mem_cap", JS_NewCFunction(g_ctx, js_af_mem_cap, "__af_mem_cap", 0));
    JS_SetPropertyStr(g_ctx, global, "__af_op", JS_NewCFunction(g_ctx, js_af_op, "__af_op", 1));
    JS_SetPropertyStr(g_ctx, global, "__af_host_call", JS_NewCFunction(g_ctx, js_af_host_call, "__af_host_call", 2));
    JS_SetPropertyStr(g_ctx, global, "exports", JS_NewObject(g_ctx));
    JS_FreeValue(g_ctx, global);

    set_result("", 0, 0);
    return 0;
}

__attribute__((export_name("qjs_set_memory_limit")))
void qjs_set_memory_limit(uint32_t limit) {
    if (g_rt == NULL) {
        return;
    }
    JS_SetMemoryLimit(g_rt, limit == 0 ? (size_t)-1 : (size_t)limit);
}

__attribute__((export_name("qjs_set_max_stack_size")))
void qjs_set_max_stack_size(uint32_t stack_size) {
    if (g_rt == NULL) {
        return;
    }
    JS_SetMaxStackSize(g_rt, (size_t)stack_size);
}

__attribute__((export_name("qjs_memory_used")))
uint32_t qjs_memory_used(void) {
    if (g_rt == NULL) {
        return 0;
    }
    JSMemoryUsage mu;
    JS_ComputeMemoryUsage(g_rt, &mu);
    return (uint32_t)mu.malloc_size;
}

static char *dup_cstr(uint32_t ptr, uint32_t len, const char *fallback) {
    if (ptr == 0 || len == 0) {
        size_t fl = fallback ? strlen(fallback) : 0;
        char *buf = (char *)malloc(fl + 1);
        if (!buf) return NULL;
        if (fl > 0) memcpy(buf, fallback, fl);
        buf[fl] = '\0';
        return buf;
    }
    char *buf = (char *)malloc((size_t)len + 1);
    if (!buf) return NULL;
    memcpy(buf, (const void *)(uintptr_t)ptr, (size_t)len);
    buf[len] = '\0';
    return buf;
}

__attribute__((export_name("qjs_compile")))
int32_t qjs_compile(uint32_t name_ptr, uint32_t name_len, uint32_t code_ptr, uint32_t code_len) {
    if (g_ctx == NULL) return 1;
    char *name_buf = dup_cstr(name_ptr, name_len, "<eval>");
    char *code_buf = dup_cstr(code_ptr, code_len, "");
    if (!name_buf || !code_buf) {
        free(name_buf);
        free(code_buf);
        set_result("out of memory", 13, 1);
        return 1;
    }

    JSValue val = JS_Eval(g_ctx, code_buf, (size_t)code_len, name_buf,
                          JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    free(name_buf);
    free(code_buf);

    if (JS_IsException(val)) {
        store_exception(g_ctx);
        return 1;
    }
    size_t bc_len = 0;
    uint8_t *bc = JS_WriteObject(g_ctx, &bc_len, val, JS_WRITE_OBJ_BYTECODE);
    JS_FreeValue(g_ctx, val);
    if (bc == NULL) {
        store_exception(g_ctx);
        return 1;
    }
    set_result((const char *)bc, bc_len, 0);
    js_free(g_ctx, bc);
    return 0;
}

__attribute__((export_name("qjs_eval")))
int32_t qjs_eval(uint32_t name_ptr, uint32_t name_len, uint32_t code_ptr, uint32_t code_len) {
    if (g_ctx == NULL) return 1;
    char *name_buf = dup_cstr(name_ptr, name_len, "<eval>");
    char *code_buf = dup_cstr(code_ptr, code_len, "");
    if (!name_buf || !code_buf) {
        free(name_buf);
        free(code_buf);
        set_result("out of memory", 13, 1);
        return 1;
    }

    JSValue val = JS_Eval(g_ctx, code_buf, (size_t)code_len, name_buf, JS_EVAL_TYPE_GLOBAL);
    free(name_buf);
    free(code_buf);

    return store_json_result(g_ctx, val);
}

__attribute__((export_name("qjs_eval_bytecode")))
int32_t qjs_eval_bytecode(uint32_t bc_ptr, uint32_t bc_len) {
    if (g_ctx == NULL) return 1;
    JSValue obj = JS_ReadObject(g_ctx, (const uint8_t *)(uintptr_t)bc_ptr, (size_t)bc_len, JS_READ_OBJ_BYTECODE);
    if (JS_IsException(obj)) {
        store_exception(g_ctx);
        return 1;
    }
    /* JS_EvalFunction consumes obj even on error. */
    JSValue val = JS_EvalFunction(g_ctx, obj);
    return store_json_result(g_ctx, val);
}

__attribute__((export_name("qjs_has_hook")))
int32_t qjs_has_hook(uint32_t fn_ptr, uint32_t fn_len) {
    if (g_ctx == NULL) return 0;
    char *fn_buf = dup_cstr(fn_ptr, fn_len, "");
    if (!fn_buf) return 0;
    JSValue fn = lookup_callable(g_ctx, fn_buf);
    free(fn_buf);
    int32_t found = JS_IsFunction(g_ctx, fn) ? 1 : 0;
    JS_FreeValue(g_ctx, fn);
    return found;
}

__attribute__((export_name("qjs_call_global")))
int32_t qjs_call_global(uint32_t fn_ptr, uint32_t fn_len,
                        uint32_t args_json_ptr, uint32_t args_json_len,
                        uint32_t pass_ext_host) {
    if (g_ctx == NULL) return 1;
    char *fn_buf = dup_cstr(fn_ptr, fn_len, "");
    if (!fn_buf) {
        set_result("out of memory", 13, 1);
        return 1;
    }
    JSValue fn = lookup_callable(g_ctx, fn_buf);
    free(fn_buf);
    if (!JS_IsFunction(g_ctx, fn)) {
        JS_FreeValue(g_ctx, fn);
        return 2; /* not found */
    }

    int argc = 0;
    JSValue argv_stack[8];
    JSValue *argv = argv_stack;
    JSValue parsed_args = JS_UNDEFINED;

    if (args_json_ptr != 0 && args_json_len > 0) {
        char *args_buf = dup_cstr(args_json_ptr, args_json_len, "[]");
        if (!args_buf) {
            JS_FreeValue(g_ctx, fn);
            set_result("out of memory", 13, 1);
            return 1;
        }
        parsed_args = JS_ParseJSON(g_ctx, args_buf, (size_t)args_json_len, "<args>");
        free(args_buf);
        if (JS_IsException(parsed_args)) {
            JS_FreeValue(g_ctx, fn);
            store_exception(g_ctx);
            return 1;
        }
        if (JS_IsArray(parsed_args)) {
            JSValue len_val = JS_GetPropertyStr(g_ctx, parsed_args, "length");
            int32_t arr_len = 0;
            JS_ToInt32(g_ctx, &arr_len, len_val);
            JS_FreeValue(g_ctx, len_val);
            if (arr_len < 0) arr_len = 0;
            int total = arr_len + (pass_ext_host ? 1 : 0);
            if (total > 8) {
                argv = (JSValue *)malloc(sizeof(JSValue) * (size_t)total);
                if (!argv) {
                    JS_FreeValue(g_ctx, parsed_args);
                    JS_FreeValue(g_ctx, fn);
                    set_result("out of memory", 13, 1);
                    return 1;
                }
            }
            for (int32_t i = 0; i < arr_len; i++) {
                argv[i] = JS_GetPropertyUint32(g_ctx, parsed_args, (uint32_t)i);
            }
            argc = arr_len;
        } else {
            argv[0] = JS_DupValue(g_ctx, parsed_args);
            argc = 1;
        }
        JS_FreeValue(g_ctx, parsed_args);
    }

    if (pass_ext_host != 0) {
        JSValue global = JS_GetGlobalObject(g_ctx);
        JSValue ext_host = JS_GetPropertyStr(g_ctx, global, "__af_ext_host");
        JS_FreeValue(g_ctx, global);
        argv[argc++] = ext_host;
    }

    JSValue res = JS_Call(g_ctx, fn, JS_UNDEFINED, argc, argv);
    for (int i = 0; i < argc; i++) {
        JS_FreeValue(g_ctx, argv[i]);
    }
    if (argv != argv_stack) {
        free(argv);
    }
    JS_FreeValue(g_ctx, fn);

    return store_json_result(g_ctx, res);
}

__attribute__((export_name("qjs_result_ptr")))
uint32_t qjs_result_ptr(void) {
    return (uint32_t)(uintptr_t)g_result;
}

__attribute__((export_name("qjs_result_len")))
uint32_t qjs_result_len(void) {
    return g_result_len;
}

__attribute__((export_name("qjs_is_error")))
int32_t qjs_is_error(void) {
    return g_is_error;
}
