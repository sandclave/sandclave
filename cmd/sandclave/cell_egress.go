package main

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/netguard"
)

const maxCellEgressTransports = 64

type cellEgressMeta struct {
	plan          string
	egressProfile string
}

// cellEgressResolver resolves host-defined per-plan and per-cell egress
// profiles (profiles.egress) for virtual cells and caches bounded transports
// keyed by netguard.Policy.Digest().
type cellEgressResolver struct {
	cfg        *config.Config
	cellsStore *cells.Store
	log        *slog.Logger

	mu             sync.RWMutex
	cellMeta       map[string]cellEgressMeta
	transports     map[string]*http.Transport
	transportOrder []string
}

func newCellEgressResolver(cfg *config.Config, cellsStore *cells.Store, log *slog.Logger) *cellEgressResolver {
	return &cellEgressResolver{
		cfg:        cfg,
		cellsStore: cellsStore,
		log:        log,
		cellMeta:   make(map[string]cellEgressMeta),
		transports: make(map[string]*http.Transport),
	}
}

func (r *cellEgressResolver) Invalidate(cellID string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cellID == "" {
		r.cellMeta = make(map[string]cellEgressMeta)
		return
	}
	delete(r.cellMeta, cellID)
}

func (r *cellEgressResolver) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, tr := range r.transports {
		tr.CloseIdleConnections()
	}
	r.transports = make(map[string]*http.Transport)
	r.transportOrder = nil
}

func (r *cellEgressResolver) lookupMeta(ctx context.Context, cellID string) (cellEgressMeta, bool) {
	r.mu.RLock()
	meta, ok := r.cellMeta[cellID]
	r.mu.RUnlock()
	if ok {
		return meta, true
	}
	if r.cellsStore == nil {
		return cellEgressMeta{}, true
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c, err := r.cellsStore.GetCell(ctx, cellID)
	if err != nil {
		if r.log != nil {
			r.log.Warn("cell egress lookup failed; failing closed", "cell", cellID, "err", err)
		}
		return cellEgressMeta{}, false
	}
	meta = cellEgressMeta{
		plan:          c.Plan,
		egressProfile: c.EgressProfile,
	}
	r.mu.Lock()
	r.cellMeta[cellID] = meta
	r.mu.Unlock()
	return meta, true
}

// PolicyForCell resolves the effective netguard.Policy for cellID on channel
// (e.g. "http", "sandbox", or "" for root net policy). Unknown cells or
// unknown egress profiles fail closed with DenyAll: true.
func (r *cellEgressResolver) PolicyForCell(ctx context.Context, cellID, channel string, forceNoPrivate bool) netguard.Policy {
	if r == nil || r.cfg == nil {
		return netguard.Policy{DenyAll: true}
	}
	var (
		base netguard.Policy
		err  error
	)
	if channel != "" {
		base, err = r.cfg.ChannelNetPolicy(channel)
	} else {
		base, err = r.cfg.BaseNetPolicy()
	}
	if err != nil {
		return netguard.Policy{DenyAll: true}
	}
	if forceNoPrivate {
		base = base.ForcePublicOnly()
	}
	meta, ok := r.lookupMeta(ctx, cellID)
	if !ok {
		return netguard.Policy{DenyAll: true}
	}
	pol, perr := r.cfg.ResolveCellEgress(meta.egressProfile, meta.plan, base)
	if perr != nil {
		if r.log != nil {
			r.log.Warn("cell egress resolution failed; failing closed", "cell", cellID, "err", perr)
		}
		return netguard.Policy{DenyAll: true}
	}
	return pol
}

func (r *cellEgressResolver) transportFor(pol netguard.Policy) *http.Transport {
	key := pol.Digest()
	r.mu.RLock()
	tr, ok := r.transports[key]
	r.mu.RUnlock()
	if ok {
		return tr
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if tr, ok = r.transports[key]; ok {
		return tr
	}
	tr = pol.Transport()
	if len(r.transportOrder) >= maxCellEgressTransports {
		oldest := r.transportOrder[0]
		r.transportOrder = r.transportOrder[1:]
		if oldTr, exists := r.transports[oldest]; exists {
			oldTr.CloseIdleConnections()
			delete(r.transports, oldest)
		}
	}
	r.transports[key] = tr
	r.transportOrder = append(r.transportOrder, key)
	return tr
}

// HTTPClientForCell returns an SSRF-guarded *http.Client bound to cellID's
// resolved egress policy, with redirects disabled.
func (r *cellEgressResolver) HTTPClientForCell(ctx context.Context, cellID string, timeout time.Duration) *http.Client {
	pol := r.PolicyForCell(ctx, cellID, "", true)
	return &http.Client{
		Transport: r.transportFor(pol),
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// MediaHTTPClientForCell returns an SSRF-guarded *http.Client bound to cellID's
// resolved egress policy for media downloads, permitting up to 5 HTTP(S)
// redirects (each hop stays on the cell's netguard transport).
func (r *cellEgressResolver) MediaHTTPClientForCell(ctx context.Context, cellID string, timeout time.Duration) *http.Client {
	pol := r.PolicyForCell(ctx, cellID, "", true)
	return &http.Client{
		Transport: r.transportFor(pol),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
