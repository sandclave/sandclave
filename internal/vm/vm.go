// Package vm wraps the pure-Go QuickJS-NG + wazero TypeScript/JavaScript
// engine behind a minimal Go Start/Resume/Close API.
//
// One State owns one isolated QuickJS-NG Wasm runtime and (once Start is called)
// one worker goroutine that executes the loop and yields across channels on
// host ops. A State must be driven from a single caller goroutine at a time
// (session actors and the router guarantee this).
package vm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sandclave/sandclave/internal/script"
	"github.com/sandclave/sandclave/internal/standardtools"
)

// Status of a Start/Resume drive step.
type Status int

const (
	Finished Status = iota // loop returned (session over)
	Yielded                // loop made an op request (see message)
	Failed                 // runtime or compile error (see message)
)

var (
	errInstructionBudget = errors.New("instruction budget exceeded")
	errClosed            = errors.New("vm state closed")
)

type stepResult struct {
	status Status
	msg    string
}

type resumeMsg struct {
	respJSON string
	ok       bool
}

// State is a sandboxed QuickJS-NG Wasm runtime + channel-bridged loop worker.
// Not safe for concurrent Start/Resume calls from multiple caller goroutines.
type State struct {
	rt               *script.Runtime
	instrBudget      int64
	sliceTimeout     time.Duration
	memCap           atomic.Int64
	memCapDirty      atomic.Bool
	isSealed         bool
	hasStandardTools bool

	watchdogMu    sync.Mutex
	watchdogTimer *time.Timer
	watchdogGen   atomic.Uint64
	budgetTripped atomic.Bool

	started   bool
	inWorker  atomic.Bool
	finished  bool
	closed    atomic.Bool
	closeOnce sync.Once
	stepCh    chan stepResult
	resumeCh  chan resumeMsg
	stopCh    chan struct{}
	doneCh    chan struct{}
}

// budgetDuration maps a legacy instruction budget count onto a per-resume CPU
// watchdog duration so runaway pure-JS loops still interrupt promptly.
func budgetDuration(instrBudget int64) time.Duration {
	if instrBudget <= 0 {
		return 0
	}
	d := time.Duration(instrBudget) * 5 * time.Microsecond
	if d < 25*time.Millisecond {
		return 25 * time.Millisecond
	}
	if d > 5*time.Second {
		return 5 * time.Second
	}
	return d
}

// New creates a sandboxed QuickJS-NG state. instrBudget configures the
// per-resume CPU watchdog limit (0 = unlimited). The underlying Wasm runtime
// is instantiated lazily on first Eval/Start so SetMemoryCap applies to its
// Wasm linear-memory page ceiling.
func New(instrBudget int64) *State {
	return &State{
		instrBudget: instrBudget,
	}
}

func (s *State) ensureRuntime() error {
	if s.rt != nil {
		return nil
	}
	if s.closed.Load() {
		return errClosed
	}
	rt, err := script.NewRuntime(script.RuntimeOptions{
		MemoryLimitBytes: s.memCap.Load(),
		NowUnix:          func() int64 { return time.Now().Unix() },
		MemCap:           func() int64 { return s.memCap.Load() },
		HostOp:           s.hostOp,
	})
	if err != nil {
		return err
	}
	s.rt = rt
	return nil
}

func (s *State) armWatchdog() {
	d := s.sliceTimeout
	if d <= 0 {
		d = budgetDuration(s.instrBudget)
	}
	if d <= 0 {
		return
	}
	s.watchdogMu.Lock()
	defer s.watchdogMu.Unlock()
	if s.closed.Load() {
		return
	}
	if s.watchdogTimer != nil {
		s.watchdogTimer.Stop()
	}
	s.budgetTripped.Store(false)
	gen := s.watchdogGen.Add(1)
	s.watchdogTimer = time.AfterFunc(d, func() {
		s.watchdogMu.Lock()
		active := s.watchdogGen.Load() == gen && !s.closed.Load()
		if active {
			s.budgetTripped.Store(true)
			if s.rt != nil {
				s.rt.Cancel()
			}
		}
		s.watchdogMu.Unlock()
	})
}

func (s *State) disarmWatchdog() {
	s.watchdogMu.Lock()
	s.watchdogGen.Add(1)
	if s.watchdogTimer != nil {
		s.watchdogTimer.Stop()
		s.watchdogTimer = nil
	}
	s.watchdogMu.Unlock()
}

func (s *State) hostOp(reqJSON string) (string, bool, int32) {
	if !s.inWorker.Load() {
		return "cannot yield outside loop execution", false, 1
	}

	s.disarmWatchdog()
	if s.budgetTripped.Load() {
		return "", false, 3
	}

	select {
	case s.stepCh <- stepResult{status: Yielded, msg: reqJSON}:
	case <-s.stopCh:
		return "", false, 3
	}

	select {
	case r := <-s.resumeCh:
		if s.closed.Load() {
			return "", false, 3
		}
		if s.rt != nil {
			s.rt.ClearInterrupt()
			s.flushMemoryCap()
		}
		if capBytes := s.memCap.Load(); capBytes > 0 && int64(len(r.respJSON)) > capBytes {
			return "out of memory", false, 2
		}
		s.armWatchdog()
		return r.respJSON, r.ok, 0
	case <-s.stopCh:
		return "", false, 3
	}
}

// SetSliceTimeout configures an explicit per-resume CPU watchdog duration (0 = inherit instrBudget).
func (s *State) SetSliceTimeout(d time.Duration) {
	if s == nil {
		return
	}
	s.sliceTimeout = d
}

// SetMemoryCap configures a hard QuickJS/Wasm linear-memory cap plus prelude
// string/array allocation guards in bytes (0 = uncapped JS heap). Exceeding a
// cap raises an out-of-memory error inside the VM without affecting the host.
func (s *State) SetMemoryCap(capBytes int64) {
	if s == nil {
		return
	}
	s.memCap.Store(capBytes)
	s.memCapDirty.Store(true)
}

func (s *State) flushMemoryCap() {
	if s.rt != nil && s.memCapDirty.Swap(false) {
		s.rt.SetMemoryLimit(s.memCap.Load())
	}
}

// Close destroys the state, interrupts any running loop worker, and waits for
// the worker goroutine (if started) to exit cleanly before releasing Wasm resources.
func (s *State) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.disarmWatchdog()
		if s.rt != nil {
			s.rt.Cancel()
		}
		if s.stopCh != nil {
			close(s.stopCh)
		}
		if s.started && s.doneCh != nil {
			<-s.doneCh
		}
		if s.rt != nil {
			s.rt.Close()
		}
	})
}

// Eval compiles (stripping TypeScript annotations when present) and executes
// a chunk on the runtime before Start (e.g. to load the prelude, support
// chunks, or route helpers).
func (s *State) Eval(name, code string) error {
	if s.started {
		return errors.New("cannot Eval after Start")
	}
	if err := s.ensureRuntime(); err != nil {
		return err
	}
	isTS := name != "@prelude" && name != "@json"
	prog, err := script.Compile(name, code, isTS)
	if err != nil {
		return err
	}
	if err := s.loadLibraries(prog); err != nil {
		return err
	}
	useBudget := s.instrBudget > 0 && isTS
	if useBudget {
		s.armWatchdog()
		defer func() {
			s.disarmWatchdog()
			if s.rt != nil {
				s.rt.ClearInterrupt()
			}
		}()
	}
	if _, err := s.rt.RunProgram(context.Background(), prog); err != nil {
		return errors.New(s.formatJSError(prog, err))
	}
	return nil
}

// Install the opt-in compiler dependency once, before any user chunk runs
// and before sealing the normal Prelude v2 namespaces.
func (s *State) loadLibraries(prog *script.Program) error {
	if s.hasStandardTools || !prog.UsesStandardTools {
		return nil
	}
	s.hasStandardTools = true
	if err := s.Eval("@standard_tools.ts", standardtools.Source); err != nil {
		s.hasStandardTools = false
		return err
	}
	return nil
}

const sealGlobalsJS = `(function(g) {
  var names = [
    "af", "session", "log", "time", "os", "agent", "scheduler", "store",
    "user", "memory", "tool", "tools", "shell", "ssh", "http", "search",
    "browser", "runtime", "credential", "mail", "llm", "chat", "openai", "files",
    "json", "router"
  ];
  for (var i = 0; i < names.length; i++) {
    var obj = g[names[i]];
    if (obj && typeof obj === "object") {
      var keys = Object.keys(obj);
      for (var j = 0; j < keys.length; j++) {
        var child = obj[keys[j]];
        if (child && typeof child === "object") {
          Object.freeze(child);
        }
      }
      Object.freeze(obj);
    }
  }
})(globalThis);`

var (
	sealGlobalsOnce sync.Once
	sealGlobalsProg *script.Program
	sealGlobalsErr  error
)

func getSealGlobalsProg() (*script.Program, error) {
	sealGlobalsOnce.Do(func() {
		sealGlobalsProg, sealGlobalsErr = script.Compile("@seal", sealGlobalsJS, false)
	})
	return sealGlobalsProg, sealGlobalsErr
}

// sealGlobals freezes the prelude and service namespace objects read-only
// before user code runs in Start. (`api` is already a frozen Proxy.)
func (s *State) sealGlobals() {
	if s.isSealed || s.rt == nil {
		return
	}
	s.isSealed = true
	if prog, err := getSealGlobalsProg(); err == nil && prog != nil {
		_, _ = s.rt.RunProgram(context.Background(), prog)
	}
}

// Start seals prelude namespaces, compiles and executes the chunk top-level
// (which may yield host ops), and then invokes the named global/exported loop
// function. name identifies the chunk in version refusals and compile errors.
func (s *State) Start(fn, name, code string) (Status, string) {
	if err := CheckChunkVersion(name, code); err != nil {
		return Failed, err.Error()
	}
	if err := s.ensureRuntime(); err != nil {
		return Failed, err.Error()
	}
	prog, err := script.Compile(name, code, true)
	if err != nil {
		return Failed, err.Error()
	}

	if err := s.loadLibraries(prog); err != nil {
		return Failed, err.Error()
	}
	s.sealGlobals()
	s.flushMemoryCap()

	s.stepCh = make(chan stepResult, 1)
	s.resumeCh = make(chan resumeMsg)
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	s.started = true
	s.finished = false

	go s.runWorker(fn, prog)

	res := <-s.stepCh
	if res.status != Yielded {
		s.finished = true
	}
	return res.status, res.msg
}

func (s *State) runWorker(fn string, prog *script.Program) {
	s.inWorker.Store(true)
	defer func() {
		s.inWorker.Store(false)
		s.disarmWatchdog()
		close(s.doneCh)
	}()

	s.armWatchdog()
	if _, err := s.rt.RunProgram(context.Background(), prog); err != nil {
		s.disarmWatchdog()
		if s.closed.Load() {
			return
		}
		s.sendResult(stepResult{status: Failed, msg: s.formatJSError(prog, err)})
		return
	}

	if _, err := s.rt.CallGlobal(context.Background(), fn, "", false); err != nil {
		s.disarmWatchdog()
		if s.closed.Load() {
			return
		}
		if errors.Is(err, script.ErrNotFound) {
			s.sendResult(stepResult{
				status: Failed,
				msg:    fmt.Sprintf("global '%s' is not defined (loop plugin must define it)", fn),
			})
			return
		}
		s.sendResult(stepResult{status: Failed, msg: s.formatJSError(prog, err)})
		return
	}

	s.disarmWatchdog()
	s.sendResult(stepResult{status: Finished})
}

func (s *State) sendResult(res stepResult) {
	select {
	case s.stepCh <- res:
	case <-s.stopCh:
	}
}

// Resume answers a yielded op request by passing [respJSON, ok] back to the
// suspended __af_op call inside the worker goroutine.
func (s *State) Resume(respJSON string, ok bool) (Status, string) {
	if !s.started || s.finished || s.closed.Load() {
		return Failed, "cannot resume unstarted VM state"
	}
	select {
	case s.resumeCh <- resumeMsg{respJSON: respJSON, ok: ok}:
	case <-s.doneCh:
		return Failed, "cannot resume finished VM state"
	case <-s.stopCh:
		return Failed, "cannot resume closed VM state"
	}

	res := <-s.stepCh
	if res.status != Yielded {
		s.finished = true
	}
	return res.status, res.msg
}

func (s *State) formatJSError(prog *script.Program, err error) string {
	if err == nil {
		return ""
	}
	if s.budgetTripped.Load() || errors.Is(err, errInstructionBudget) {
		return errInstructionBudget.Error()
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" {
		return err.Error()
	}
	return prog.RemapError(msg)
}

// CompileCheck validates that code strips TypeScript cleanly and parses under
// QuickJS-NG (used by hot reload, CLI validation, and contract tests before swapping loops).
func CompileCheck(name, code string) error {
	_, err := script.Compile(name, code, true)
	return err
}
