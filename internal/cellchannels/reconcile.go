package cellchannels

import (
	"context"
	"time"

	"github.com/sandclave/sandclave/internal/core/cells"
)

// Start launches the background reconciler for stateful outbound virtual-cell
// channels. Call after httpd.Server.Start().
func (m *Manager) Start(parent context.Context) {
	if m == nil || m.opts.Store == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	m.parent = ctx
	m.cancel = cancel
	m.mu.Unlock()

	go func() {
		m.reconcile(ctx)
		t := time.NewTicker(m.opts.ReconcileInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
				m.reconcile(ctx)
			case <-t.C:
				m.reconcile(ctx)
			}
		}
	}()
}

func (m *Manager) triggerReconcile() {
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *Manager) reconcile(ctx context.Context) {
	if ctx.Err() != nil || m.opts.Store == nil {
		return
	}
	recs, err := m.opts.Store.ListAllActiveChannels(ctx)
	if err != nil {
		m.log.Warn("cell channel reconcile list failed", "err", err)
		return
	}
	cellCache := map[string]cells.Cell{}
	desired := map[string]struct{}{}
	for _, rec := range recs {
		if cells.IsLegacyTelegramChannel(rec) {
			continue
		}
		sc, derr := cells.DecodeStoredChannelConfig(rec)
		if derr != nil || !cells.ChannelModeIsStateful(rec.Type, sc.Config.Mode) {
			continue
		}
		cell, ok := cellCache[rec.CellID]
		if !ok {
			c, cerr := m.opts.Store.GetCell(ctx, rec.CellID)
			if cerr != nil {
				continue
			}
			cell = c
			cellCache[rec.CellID] = cell
		}
		if cell.Status != cells.StatusActive || !m.allowsCell(cell) {
			continue
		}
		chanName := cells.GenericChannelName(rec.CellID, rec.ID)
		desired[chanName] = struct{}{}

		pol := m.policyForCell(ctx, rec.CellID)
		polHash := pol.Digest()

		m.mu.RLock()
		cur, exists := m.stateful[chanName]
		m.mu.RUnlock()
		if exists && cur.record.UpdatedAt == rec.UpdatedAt && cur.policyHash == polHash {
			continue
		}

		// Stop old instance before starting updated one.
		if exists {
			m.stopStateful(chanName)
		}
		ent, berr := m.buildEntry(ctx, rec, cell, pol)
		if berr != nil {
			m.log.Warn("cell stateful channel build failed", "channel", chanName, "type", rec.Type, "err", berr)
			continue
		}
		if ent.startFn == nil {
			continue
		}
		var chCancel context.CancelFunc
		var serr error
		if m.opts.StartManaged != nil {
			chCancel, serr = m.opts.StartManaged(ctx, chanName, ent.startFn)
		} else {
			chCtx, cfn := context.WithCancel(ctx)
			chCancel = cfn
			serr = ent.startFn(chCtx)
			if serr != nil {
				cfn()
			}
		}
		if serr != nil {
			m.log.Warn("cell stateful channel start failed", "channel", chanName, "type", rec.Type, "err", serr)
			if ent.closer != nil {
				ent.closer()
			}
			continue
		}
		ent.cancel = chCancel
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			chCancel()
			if ent.closer != nil {
				ent.closer()
			}
			return
		}
		m.stateful[chanName] = ent
		m.mu.Unlock()
		m.log.Info("cell stateful channel reconciled", "channel", chanName, "type", rec.Type, "mode", sc.Config.Mode)
	}

	var stale []string
	m.mu.RLock()
	for k := range m.stateful {
		if _, keep := desired[k]; !keep {
			stale = append(stale, k)
		}
	}
	m.mu.RUnlock()
	for _, k := range stale {
		m.stopStateful(k)
		m.log.Info("cell stateful channel stopped", "channel", k)
	}
}

func (m *Manager) stopStateful(chanName string) {
	m.mu.Lock()
	ent, ok := m.stateful[chanName]
	if ok {
		delete(m.stateful, chanName)
	}
	m.mu.Unlock()
	if !ok || ent == nil {
		return
	}
	if ent.cancel != nil {
		ent.cancel()
	}
	if ent.closer != nil {
		ent.closer()
	}
}
