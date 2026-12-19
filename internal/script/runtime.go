// Package script provides a pure-Go TypeScript/JavaScript compilation and
// sandboxed execution layer built on QuickJS-NG running inside wazero.
package script

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed quickjs.wasm
var quickjsWasm []byte

const (
	compileCacheMaxPrograms = 4096
	defaultMaxCallStack     = 256

	wasmPageSize       int64 = 65536
	wasmBaseOverhead   int64 = 4 << 20  // 4 MiB for 1 MiB C stack + libc + base QuickJS state
	minWasmMemoryPages       = 96       // 6 MiB minimum linear memory
	defaultMaxPages          = 4096     // 256 MiB ceiling when JS limit is uncapped
	compilerHeapCap    int64 = 32 << 20 // 32 MiB cap for the shared bytecode compiler
	compilerRecycleAt        = 8 << 20  // recreate compiler VM if retained bytes exceed 8 MiB
	maxQuickJSStack          = 512 * 1024
	minQuickJSStack          = 24 * 1024
)

// ErrNotFound is returned by CallGlobal when the named function is not defined
// on globalThis, exports, or module.exports.
var ErrNotFound = errors.New("function not found")

// Program is compiled QuickJS bytecode stripped of TypeScript annotations.
// Bytecode bytes are immutable and safe to reuse across runtimes.
type Program struct {
	Name              string
	Bytecode          []byte
	UsesStandardTools bool
	origins           sourceMap
}

// RemapError translates a QuickJS trace to the source files of this program.
func (p *Program) RemapError(msg string) string {
	return p.origins.remap(p.Name, msg)
}

type compiledProgram struct {
	prog *Program
	err  string
}

var compilation = struct {
	sync.RWMutex
	programs map[[32]byte]compiledProgram
}{
	programs: map[[32]byte]compiledProgram{},
}

var (
	sharedCacheOnce sync.Once
	sharedCache     wazero.CompilationCache
)

func compilationCache() wazero.CompilationCache {
	sharedCacheOnce.Do(func() {
		sharedCache = wazero.NewCompilationCache()
	})
	return sharedCache
}

var compilerState = struct {
	mu sync.Mutex
	rt *Runtime
}{}

func cacheKey(name string, isTS bool, src string) [32]byte {
	h := sha256.New()
	h.Write([]byte(name))
	if isTS {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	h.Write([]byte(src))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func storeCompiled(key [32]byte, entry compiledProgram) {
	compilation.Lock()
	if len(compilation.programs) >= compileCacheMaxPrograms {
		compilation.programs = map[[32]byte]compiledProgram{}
	}
	compilation.programs[key] = entry
	compilation.Unlock()
}

// Compile strips TypeScript (when isTS is true) and compiles src into an
// immutable, lock-free shared *Program keyed by (name, isTS, SHA-256).
func Compile(name, src string, isTS bool) (*Program, error) {
	key := cacheKey(name, isTS, src)
	compilation.RLock()
	entry, ok := compilation.programs[key]
	compilation.RUnlock()
	if ok {
		if entry.err != "" {
			return nil, errors.New(entry.err)
		}
		return entry.prog, nil
	}

	jsSrc := src
	var origins sourceMap
	if isTS {
		origins = readSources(src)
		if len(origins) > 0 {
			// The guest only needs a display name. Keep host paths and the
			// generated table out of bytecode and guest-visible error stacks.
			if filepath.IsAbs(name) {
				name = filepath.Base(name)
			}
			first, rest, _ := strings.Cut(src, "\n")
			_, body, _ := strings.Cut(rest, "\n")
			src = first + "\n\n" + body
		}
		jsSrc = StripTS(src)
	}

	bc, err := compileToBytecode(name, jsSrc)
	if err != nil {
		msg := origins.remap(name, formatScriptError(name, err))
		storeCompiled(key, compiledProgram{err: msg})
		return nil, errors.New(msg)
	}
	prog := &Program{Name: name, Bytecode: bc, UsesStandardTools: usesStandardTools(jsSrc), origins: origins}
	storeCompiled(key, compiledProgram{prog: prog})
	return prog, nil
}

func compileToBytecode(name, jsSrc string) ([]byte, error) {
	compilerState.mu.Lock()
	defer compilerState.mu.Unlock()

	if compilerState.rt == nil {
		rt, err := NewRuntime(RuntimeOptions{MemoryLimitBytes: compilerHeapCap})
		if err != nil {
			return nil, err
		}
		compilerState.rt = rt
	}

	bc, err := compilerState.rt.compileJS(context.Background(), name, jsSrc)
	if err != nil {
		// Check if it was a Wasm-level failure rather than a JS syntax error.
		if compilerState.rt.MemoryUsed() > compilerRecycleAt {
			compilerState.rt.Close()
			compilerState.rt = nil
		}
		return nil, err
	}
	if compilerState.rt.MemoryUsed() > compilerRecycleAt {
		compilerState.rt.Close()
		compilerState.rt = nil
	}
	return bc, nil
}

func formatScriptError(name string, err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if name != "" && !strings.Contains(msg, name) {
		return fmt.Sprintf("%s: %s", name, msg)
	}
	return msg
}

// RuntimeOptions configures an isolated QuickJS-NG Wasm runtime instance.
type RuntimeOptions struct {
	MaxCallStack     int
	MemoryLimitBytes int64
	NowUnix          func() int64
	MemCap           func() int64
	HostOp           func(reqJSON string) (respJSON string, ok bool, status int32)
	HostCall         func(kind uint32, argJSON string) (respJSON string, err error)
}

// Runtime owns a single isolated QuickJS-NG instance running inside wazero.
// Callers must invoke execution methods sequentially from a single goroutine;
// Interrupt, Cancel, and Close are safe to call concurrently.
type Runtime struct {
	opts          RuntimeOptions
	wasmRT        wazero.Runtime
	mod           api.Module
	baseCtx       context.Context
	cancel        context.CancelFunc
	interruptFlag atomic.Bool
	closed        atomic.Bool
	closeOnce     sync.Once

	fnAlloc        api.Function
	fnFree         api.Function
	fnCompile      api.Function
	fnEval         api.Function
	fnEvalBytecode api.Function
	fnCallGlobal   api.Function
	fnHasHook      api.Function
	fnSetMemLimit  api.Function
	fnMemUsed      api.Function
	fnResPtr       api.Function
	fnResLen       api.Function
	fnIsErr        api.Function
}

const maxGuestJSONBytes = 16 << 20

func computeWasmMemoryPages(memLimitBytes int64) uint32 {
	if memLimitBytes <= 0 {
		return defaultMaxPages
	}
	jsCeiling := memLimitBytes
	if jsCeiling < 2<<20 {
		jsCeiling = 2 << 20
	}
	const maxWasmPages = 65536
	maxDesired := int64(maxWasmPages) * wasmPageSize
	if jsCeiling > maxDesired-wasmBaseOverhead {
		return maxWasmPages
	}
	desired := jsCeiling + wasmBaseOverhead
	pages := (desired + wasmPageSize - 1) / wasmPageSize
	if pages < minWasmMemoryPages {
		return minWasmMemoryPages
	}
	if pages > maxWasmPages {
		return maxWasmPages
	}
	return uint32(pages)
}

func computeMaxStackBytes(maxCallStack int) uint32 {
	if maxCallStack <= 0 {
		return 256 * 1024
	}
	// Each QuickJS C stack frame is roughly 1-2 KiB; scale conservatively and
	// stay strictly below the 1 MiB Wasm C stack so JS raises a clean error.
	sz := maxCallStack * 512
	if sz < minQuickJSStack {
		sz = minQuickJSStack
	}
	if sz > maxQuickJSStack {
		sz = maxQuickJSStack
	}
	return uint32(sz)
}

// NewRuntime builds a fresh, isolated QuickJS-NG + wazero runtime with hard
// Wasm linear-memory bounds and no ambient OS/filesystem/network access.
func NewRuntime(opts RuntimeOptions) (*Runtime, error) {
	baseCtx, cancel := context.WithCancel(context.Background())
	rtCfg := wazero.NewRuntimeConfig().
		WithCompilationCache(compilationCache()).
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(computeWasmMemoryPages(opts.MemoryLimitBytes))

	wasmRT := wazero.NewRuntimeWithConfig(baseCtx, rtCfg)

	r := &Runtime{
		opts:    opts,
		wasmRT:  wasmRT,
		baseCtx: baseCtx,
		cancel:  cancel,
	}

	if _, err := wasi_snapshot_preview1.Instantiate(baseCtx, wasmRT); err != nil {
		cancel()
		_ = wasmRT.Close(context.Background())
		return nil, fmt.Errorf("quickjs: instantiate WASI: %w", err)
	}
	if err := r.instantiateHostModule(baseCtx); err != nil {
		cancel()
		_ = wasmRT.Close(context.Background())
		return nil, fmt.Errorf("quickjs: instantiate host module: %w", err)
	}

	compiled, err := wasmRT.CompileModule(baseCtx, quickjsWasm)
	if err != nil {
		cancel()
		_ = wasmRT.Close(context.Background())
		return nil, fmt.Errorf("quickjs: compile wasm: %w", err)
	}

	modCfg := wazero.NewModuleConfig().
		WithName("quickjs").
		WithStartFunctions().
		WithSysWalltime().
		WithSysNanotime().
		WithRandSource(rand.Reader).
		WithStdout(io.Discard).
		WithStderr(io.Discard)

	mod, err := wasmRT.InstantiateModule(baseCtx, compiled, modCfg)
	if err != nil {
		cancel()
		_ = wasmRT.Close(context.Background())
		return nil, fmt.Errorf("quickjs: instantiate module: %w", err)
	}
	r.mod = mod

	if initFn := mod.ExportedFunction("_initialize"); initFn != nil {
		if _, err := initFn.Call(baseCtx); err != nil {
			r.Close()
			return nil, fmt.Errorf("quickjs: reactor _initialize: %w", err)
		}
	}

	r.fnAlloc = mod.ExportedFunction("qjs_alloc")
	r.fnFree = mod.ExportedFunction("qjs_free")
	r.fnCompile = mod.ExportedFunction("qjs_compile")
	r.fnEval = mod.ExportedFunction("qjs_eval")
	r.fnEvalBytecode = mod.ExportedFunction("qjs_eval_bytecode")
	r.fnCallGlobal = mod.ExportedFunction("qjs_call_global")
	r.fnHasHook = mod.ExportedFunction("qjs_has_hook")
	r.fnSetMemLimit = mod.ExportedFunction("qjs_set_memory_limit")
	r.fnMemUsed = mod.ExportedFunction("qjs_memory_used")
	r.fnResPtr = mod.ExportedFunction("qjs_result_ptr")
	r.fnResLen = mod.ExportedFunction("qjs_result_len")
	r.fnIsErr = mod.ExportedFunction("qjs_is_error")

	qjsInit := mod.ExportedFunction("qjs_init")
	if qjsInit == nil || r.fnAlloc == nil || r.fnFree == nil || r.fnEval == nil ||
		r.fnCompile == nil || r.fnEvalBytecode == nil || r.fnCallGlobal == nil {
		r.Close()
		return nil, errors.New("quickjs: missing required exports in quickjs.wasm")
	}

	var initMemLimit uint64
	if opts.MemoryLimitBytes >= 2<<20 {
		if opts.MemoryLimitBytes > math.MaxUint32-1 {
			initMemLimit = math.MaxUint32 - 1
		} else {
			initMemLimit = uint64(opts.MemoryLimitBytes)
		}
	}
	maxStack := uint64(computeMaxStackBytes(opts.MaxCallStack))
	res, err := qjsInit.Call(baseCtx, initMemLimit, maxStack)
	if err != nil {
		r.Close()
		return nil, fmt.Errorf("quickjs: qjs_init: %w", err)
	}
	if len(res) > 0 && res[0] != 0 {
		r.Close()
		return nil, errors.New("quickjs: qjs_init returned failure")
	}
	return r, nil
}

func (r *Runtime) instantiateHostModule(ctx context.Context) error {
	_, err := r.wasmRT.NewHostModuleBuilder("af_host").
		NewFunctionBuilder().
		WithFunc(func() int32 {
			if r.interruptFlag.Load() {
				return 1
			}
			return 0
		}).
		Export("should_interrupt").
		NewFunctionBuilder().
		WithFunc(func() int64 {
			if r.opts.NowUnix != nil {
				return r.opts.NowUnix()
			}
			return time.Now().Unix()
		}).
		Export("now_unix").
		NewFunctionBuilder().
		WithFunc(func() int64 {
			if r.opts.MemCap != nil {
				return r.opts.MemCap()
			}
			return r.opts.MemoryLimitBytes
		}).
		Export("mem_cap").
		NewFunctionBuilder().
		WithFunc(func(callCtx context.Context, mod api.Module, reqPtr, reqLen, outRespPtrPtr, outRespLenPtr, outOkPtr uint32) int32 {
			return r.handleHostOp(callCtx, mod, reqPtr, reqLen, outRespPtrPtr, outRespLenPtr, outOkPtr)
		}).
		Export("host_op").
		NewFunctionBuilder().
		WithFunc(func(callCtx context.Context, mod api.Module, kind, argPtr, argLen, outRespPtrPtr, outRespLenPtr uint32) int32 {
			return r.handleHostCall(callCtx, mod, kind, argPtr, argLen, outRespPtrPtr, outRespLenPtr)
		}).
		Export("host_call").
		Instantiate(ctx)
	return err
}

func (r *Runtime) writeOutString(ctx context.Context, mod api.Module, s string, outPtrPtr, outLenPtr uint32) bool {
	if len(s) == 0 {
		_ = mod.Memory().WriteUint32Le(outPtrPtr, 0)
		_ = mod.Memory().WriteUint32Le(outLenPtr, 0)
		return true
	}
	res, err := r.fnAlloc.Call(ctx, uint64(len(s)))
	if err != nil || len(res) == 0 || res[0] == 0 {
		return false
	}
	ptr := uint32(res[0])
	if !mod.Memory().Write(ptr, []byte(s)) {
		_, _ = r.fnFree.Call(ctx, uint64(ptr))
		return false
	}
	_ = mod.Memory().WriteUint32Le(outPtrPtr, ptr)
	_ = mod.Memory().WriteUint32Le(outLenPtr, uint32(len(s)))
	return true
}

func (r *Runtime) handleHostOp(ctx context.Context, mod api.Module, reqPtr, reqLen, outRespPtrPtr, outRespLenPtr, outOkPtr uint32) int32 {
	if r.opts.HostOp == nil {
		r.writeOutString(ctx, mod, "host op unavailable", outRespPtrPtr, outRespLenPtr)
		_ = mod.Memory().WriteUint32Le(outOkPtr, 0)
		return 1
	}
	var reqJSON string
	if reqLen > 0 {
		if reqLen > maxGuestJSONBytes {
			r.writeOutString(ctx, mod, "host op request exceeds size limit", outRespPtrPtr, outRespLenPtr)
			_ = mod.Memory().WriteUint32Le(outOkPtr, 0)
			return 1
		}
		raw, ok := mod.Memory().Read(reqPtr, reqLen)
		if !ok {
			r.writeOutString(ctx, mod, "out-of-bounds host op request", outRespPtrPtr, outRespLenPtr)
			_ = mod.Memory().WriteUint32Le(outOkPtr, 0)
			return 1
		}
		reqJSON = string(raw)
	}

	respJSON, ok, status := r.opts.HostOp(reqJSON)
	if ok {
		_ = mod.Memory().WriteUint32Le(outOkPtr, 1)
	} else {
		_ = mod.Memory().WriteUint32Le(outOkPtr, 0)
	}
	if !r.writeOutString(ctx, mod, respJSON, outRespPtrPtr, outRespLenPtr) {
		_ = mod.Memory().WriteUint32Le(outRespPtrPtr, 0)
		_ = mod.Memory().WriteUint32Le(outRespLenPtr, 0)
		return 2 // out of memory
	}
	return status
}

func (r *Runtime) handleHostCall(ctx context.Context, mod api.Module, kind, argPtr, argLen, outRespPtrPtr, outRespLenPtr uint32) int32 {
	if r.opts.HostCall == nil {
		r.writeOutString(ctx, mod, "host call unavailable", outRespPtrPtr, outRespLenPtr)
		return 1
	}
	var argJSON string
	if argLen > 0 {
		if argLen > maxGuestJSONBytes {
			r.writeOutString(ctx, mod, "host call argument exceeds size limit", outRespPtrPtr, outRespLenPtr)
			return 1
		}
		raw, ok := mod.Memory().Read(argPtr, argLen)
		if !ok {
			r.writeOutString(ctx, mod, "out-of-bounds host call argument", outRespPtrPtr, outRespLenPtr)
			return 1
		}
		argJSON = string(raw)
	}
	respJSON, err := r.opts.HostCall(kind, argJSON)
	if err != nil {
		r.writeOutString(ctx, mod, err.Error(), outRespPtrPtr, outRespLenPtr)
		return 1
	}
	if !r.writeOutString(ctx, mod, respJSON, outRespPtrPtr, outRespLenPtr) {
		r.writeOutString(ctx, mod, "out of memory", outRespPtrPtr, outRespLenPtr)
		return 1
	}
	return 0
}

// Interrupt marks the runtime so QuickJS aborts cleanly at its next poll.
func (r *Runtime) Interrupt() {
	if r == nil {
		return
	}
	r.interruptFlag.Store(true)
}

// ClearInterrupt resets any pending interrupt flag.
func (r *Runtime) ClearInterrupt() {
	if r == nil {
		return
	}
	r.interruptFlag.Store(false)
}

// Cancel cancels the runtime context, causing wazero (WithCloseOnContextDone)
// to abort long-running native C execution such as catastrophic regexes.
func (r *Runtime) Cancel() {
	if r == nil {
		return
	}
	r.interruptFlag.Store(true)
	if r.cancel != nil {
		r.cancel()
	}
}

// Close destroys the underlying wazero runtime and frees all resources.
func (r *Runtime) Close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		r.interruptFlag.Store(true)
		if r.cancel != nil {
			r.cancel()
		}
		if r.wasmRT != nil {
			_ = r.wasmRT.Close(context.Background())
		}
	})
}

func (r *Runtime) callContext(ctx context.Context) context.Context {
	if r.closed.Load() || r.baseCtx.Err() != nil {
		return r.baseCtx
	}
	if ctx == nil || ctx == context.Background() || ctx == context.TODO() {
		return r.baseCtx
	}
	// If caller passed a cancellable ctx, ensure Cancel/Close still aborts it.
	return ctx
}

func (r *Runtime) allocBytes(ctx context.Context, data []byte) (uint32, uint32, error) {
	if len(data) == 0 {
		return 0, 0, nil
	}
	res, err := r.fnAlloc.Call(ctx, uint64(len(data)))
	if err != nil {
		return 0, 0, err
	}
	if len(res) == 0 || res[0] == 0 {
		return 0, 0, errors.New("out of memory")
	}
	ptr := uint32(res[0])
	if !r.mod.Memory().Write(ptr, data) {
		_, _ = r.fnFree.Call(ctx, uint64(ptr))
		return 0, 0, errors.New("out-of-bounds write to guest memory")
	}
	return ptr, uint32(len(data)), nil
}

func (r *Runtime) freePtr(ptr uint32) {
	if ptr == 0 || r.fnFree == nil || r.closed.Load() {
		return
	}
	_, _ = r.fnFree.Call(r.baseCtx, uint64(ptr))
}

func (r *Runtime) readResult(ctx context.Context) ([]byte, bool, error) {
	ptrRes, err := r.fnResPtr.Call(ctx)
	if err != nil {
		return nil, true, err
	}
	lenRes, err := r.fnResLen.Call(ctx)
	if err != nil {
		return nil, true, err
	}
	errRes, err := r.fnIsErr.Call(ctx)
	if err != nil {
		return nil, true, err
	}
	isErr := len(errRes) > 0 && errRes[0] != 0
	n := uint32(0)
	if len(lenRes) > 0 {
		n = uint32(lenRes[0])
	}
	if n == 0 || len(ptrRes) == 0 || ptrRes[0] == 0 {
		return nil, isErr, nil
	}
	if n > maxGuestJSONBytes {
		return nil, true, errors.New("guest result exceeds size limit")
	}
	raw, ok := r.mod.Memory().Read(uint32(ptrRes[0]), n)
	if !ok {
		return nil, true, errors.New("out-of-bounds read from guest result")
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp, isErr, nil
}

func (r *Runtime) compileJS(ctx context.Context, name, jsSrc string) ([]byte, error) {
	callCtx := r.callContext(ctx)
	namePtr, nameLen, err := r.allocBytes(callCtx, []byte(name))
	if err != nil {
		return nil, err
	}
	defer r.freePtr(namePtr)

	codePtr, codeLen, err := r.allocBytes(callCtx, []byte(jsSrc))
	if err != nil {
		return nil, err
	}
	defer r.freePtr(codePtr)

	res, err := r.fnCompile.Call(callCtx, uint64(namePtr), uint64(nameLen), uint64(codePtr), uint64(codeLen))
	if err != nil {
		return nil, err
	}
	raw, isErr, readErr := r.readResult(callCtx)
	if readErr != nil {
		return nil, readErr
	}
	if (len(res) > 0 && res[0] != 0) || isErr {
		return nil, errors.New(strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// MemoryUsed reports QuickJS's current malloc footprint in bytes.
func (r *Runtime) MemoryUsed() uint32 {
	if r == nil || r.fnMemUsed == nil || r.closed.Load() {
		return 0
	}
	res, err := r.fnMemUsed.Call(r.baseCtx)
	if err != nil || len(res) == 0 {
		return 0
	}
	return uint32(res[0])
}

// SetMemoryLimit adjusts QuickJS's internal allocation ceiling after setup.
// Limits below 2 MiB keep enough headroom for the loaded prelude/runtime.
func (r *Runtime) SetMemoryLimit(capBytes int64) {
	if r == nil || r.fnSetMemLimit == nil || r.closed.Load() {
		return
	}
	var limit uint64
	if capBytes <= 0 {
		limit = 0
	} else if capBytes >= 2<<20 {
		limit = uint64(capBytes)
	} else {
		used := int64(r.MemoryUsed())
		headroom := capBytes
		if headroom < 512<<10 {
			headroom = 512 << 10
		}
		limit = uint64(used + headroom)
	}
	if limit > math.MaxUint32-1 {
		limit = math.MaxUint32 - 1
	}
	_, _ = r.fnSetMemLimit.Call(r.baseCtx, limit)
}

// Eval compiles and runs a raw JS snippet in this runtime, returning its
// JSON-encoded return value (or empty string for undefined/null/non-JSON).
func (r *Runtime) Eval(ctx context.Context, name, code string) (string, error) {
	callCtx := r.callContext(ctx)
	namePtr, nameLen, err := r.allocBytes(callCtx, []byte(name))
	if err != nil {
		return "", err
	}
	defer r.freePtr(namePtr)

	codePtr, codeLen, err := r.allocBytes(callCtx, []byte(code))
	if err != nil {
		return "", err
	}
	defer r.freePtr(codePtr)

	res, err := r.fnEval.Call(callCtx, uint64(namePtr), uint64(nameLen), uint64(codePtr), uint64(codeLen))
	if err != nil {
		return "", err
	}
	raw, isErr, readErr := r.readResult(callCtx)
	if readErr != nil {
		return "", readErr
	}
	if (len(res) > 0 && res[0] != 0) || isErr {
		return "", errors.New(string(raw))
	}
	return string(raw), nil
}

// RunProgram executes precompiled bytecode in this runtime.
func (r *Runtime) RunProgram(ctx context.Context, prog *Program) (string, error) {
	if prog == nil {
		return "", nil
	}
	callCtx := r.callContext(ctx)
	bcPtr, bcLen, err := r.allocBytes(callCtx, prog.Bytecode)
	if err != nil {
		return "", err
	}
	defer r.freePtr(bcPtr)

	res, err := r.fnEvalBytecode.Call(callCtx, uint64(bcPtr), uint64(bcLen))
	if err != nil {
		return "", err
	}
	raw, isErr, readErr := r.readResult(callCtx)
	if readErr != nil {
		return "", readErr
	}
	if (len(res) > 0 && res[0] != 0) || isErr {
		return "", errors.New(string(raw))
	}
	return string(raw), nil
}

// HasHook reports whether fn exists as a callable on globalThis, exports, or module.exports.
func (r *Runtime) HasHook(ctx context.Context, fn string) bool {
	callCtx := r.callContext(ctx)
	fnPtr, fnLen, err := r.allocBytes(callCtx, []byte(fn))
	if err != nil {
		return false
	}
	defer r.freePtr(fnPtr)

	res, err := r.fnHasHook.Call(callCtx, uint64(fnPtr), uint64(fnLen))
	if err != nil || len(res) == 0 {
		return false
	}
	return res[0] != 0
}

// CallGlobal invokes fn (resolved on globalThis, exports, or module.exports)
// with arguments parsed from argsJSON (a JSON array string, e.g. "[arg1]").
// Returns ErrNotFound if no matching function is defined.
func (r *Runtime) CallGlobal(ctx context.Context, fn string, argsJSON string, passExtHost bool) (string, error) {
	callCtx := r.callContext(ctx)
	fnPtr, fnLen, err := r.allocBytes(callCtx, []byte(fn))
	if err != nil {
		return "", err
	}
	defer r.freePtr(fnPtr)

	var argsPtr, argsLen uint32
	if argsJSON != "" {
		argsPtr, argsLen, err = r.allocBytes(callCtx, []byte(argsJSON))
		if err != nil {
			return "", err
		}
		defer r.freePtr(argsPtr)
	}

	var extFlag uint64
	if passExtHost {
		extFlag = 1
	}
	res, err := r.fnCallGlobal.Call(callCtx, uint64(fnPtr), uint64(fnLen), uint64(argsPtr), uint64(argsLen), extFlag)
	if err != nil {
		return "", err
	}
	if len(res) > 0 && res[0] == 2 {
		return "", ErrNotFound
	}
	raw, isErr, readErr := r.readResult(callCtx)
	if readErr != nil {
		return "", readErr
	}
	if (len(res) > 0 && res[0] != 0) || isErr {
		return "", errors.New(string(raw))
	}
	return string(raw), nil
}

// RunWithTimeout executes fn against rt, interrupting and cancelling execution
// if ctx is cancelled or timeout elapses. It always cleans up its watcher
// goroutine before returning.
func RunWithTimeout(ctx context.Context, rt *Runtime, timeout time.Duration, fn func(callCtx context.Context) (string, error)) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	rt.ClearInterrupt()

	callCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		callCtx, cancel = context.WithTimeout(ctx, timeout)
	}

	var (
		done chan struct{}
		wg   sync.WaitGroup
	)
	if callCtx.Done() != nil {
		done = make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-callCtx.Done():
				rt.Cancel()
			case <-done:
			}
		}()
	}

	val, err := fn(callCtx)
	ctxErr := callCtx.Err()

	if done != nil {
		close(done)
		wg.Wait()
	}
	if cancel != nil {
		cancel()
	}
	rt.ClearInterrupt()

	if err != nil {
		if ctxErr != nil {
			return "", ctxErr
		}
		return "", err
	}
	return val, nil
}
