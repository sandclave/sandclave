package adminapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/accounting"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/runtime"
)

func (u *UI) mediaService() *media.Service {
	if u.deps.Users.Media != nil {
		return u.deps.Users.Media
	}
	return u.deps.Media
}

func (u *UI) instanceStorageCap() int64 {
	if u.deps.Cfg == nil {
		return 0
	}
	return u.deps.Cfg.Files.TotalMaxBytes()
}

func (u *UI) perTenantStorageCap() int64 {
	if u.deps.Cfg == nil {
		return 0
	}
	return u.deps.Cfg.Files.TenantMaxBytes()
}

func (u *UI) effectiveCellStorageCap(cell cells.Cell) int64 {
	if cell.MaxStorageBytes > 0 {
		return cell.MaxStorageBytes
	}
	if c := u.deps.CellsCfg.MaxStorageBytes(); c > 0 {
		return c
	}
	if c := u.perTenantStorageCap(); c > 0 {
		return c
	}
	return 0
}

func (u *UI) effectiveUserStorageCap(override int64) int64 {
	if override > 0 {
		return override
	}
	return u.perTenantStorageCap()
}

func (u *UI) totalStorageBytes(ctx context.Context) int64 {
	handles := map[string]int64{}
	merge := func(src map[string]int64) {
		for h, sz := range src {
			if cur, ok := handles[h]; !ok || sz > cur {
				handles[h] = sz
			}
		}
	}
	if u.deps.Users.Files != nil {
		if fh, err := u.deps.Users.Files.AllHandles(ctx); err == nil {
			merge(fh)
		}
	}
	if msvc := u.mediaService(); msvc != nil {
		if mh, err := msvc.AllHandles(ctx); err == nil {
			merge(mh)
		}
	}
	var total int64
	for _, sz := range handles {
		total += sz
	}
	return total
}

func (u *UI) allTenantStorageBytes(ctx context.Context) map[string]int64 {
	byTenant := map[string]map[string]int64{}
	merge := func(src map[string]map[string]int64) {
		for tid, handles := range src {
			dst := byTenant[tid]
			if dst == nil {
				dst = map[string]int64{}
				byTenant[tid] = dst
			}
			for h, sz := range handles {
				if cur, ok := dst[h]; !ok || sz > cur {
					dst[h] = sz
				}
			}
		}
	}
	if u.deps.Users.Files != nil {
		if fh, err := u.deps.Users.Files.AllTenantHandles(ctx); err == nil {
			merge(fh)
		}
	}
	if msvc := u.mediaService(); msvc != nil {
		if mh, err := msvc.AllTenantHandles(ctx); err == nil {
			merge(mh)
		}
	}
	out := make(map[string]int64, len(byTenant))
	for tid, handles := range byTenant {
		var total int64
		for _, sz := range handles {
			total += sz
		}
		out[tid] = total
	}
	return out
}

func (u *UI) tenantStorageBytes(ctx context.Context, tenantID string) int64 {
	if tenantID == "" {
		return 0
	}
	handles := map[string]int64{}
	merge := func(src map[string]int64) {
		for h, sz := range src {
			if cur, ok := handles[h]; !ok || sz > cur {
				handles[h] = sz
			}
		}
	}
	if u.deps.Users.Files != nil {
		if fh, err := u.deps.Users.Files.ScopeHandles(ctx, "user:"+tenantID); err == nil {
			merge(fh)
		}
	}
	if msvc := u.mediaService(); msvc != nil {
		if mh, err := msvc.ScopeHandles(ctx, "user:"+tenantID); err == nil {
			merge(mh)
		}
		if strings.HasPrefix(tenantID, "cell:") {
			if mh, err := msvc.ScopeHandles(ctx, tenantID); err == nil {
				merge(mh)
			}
		}
	}
	var total int64
	for _, sz := range handles {
		total += sz
	}
	return total
}

// UserDeps is the per-user console surface: the profile store, the ledger
// rollups, the per-call detail and the audit journal behind a profile's page,
// the quota, and the file store. Any of them may be nil when the corresponding
// subsystem is disabled, and each handler degrades with a named reason rather
// than an empty answer.
//
// The three read planes are separate fields because a deployment can keep them
// in different places: the rollups have to stay where a quota check can read
// them, while the detail and the journal are append-only and can live on a log
// plane.
type UserDeps struct {
	Identities *identity.Registry
	Store      runtime.Ledger
	Events     runtime.EventLog
	Journal    runtime.Journal
	Quota      *accounting.Quota
	Files      *files.Manager
	Media      *media.Service
	// Purge removes the runtime-store rows attributed to one profile (usage,
	// journal, file metadata). It is separate from Store so a test or an
	// embedder can wire the read planes without granting deletion.
	Purge interface {
		DeleteUserData(ctx context.Context, userID string) error
	}
}

func (u *UI) usersAvailable(w http.ResponseWriter) bool {
	if u.deps.Users.Identities == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "the identity layer is not enabled (runtime.identity.enabled)",
		})
		return false
	}
	return true
}

// handleUsers lists every profile with today's usage and quota standing.
func (u *UI) handleUsers(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	profiles, err := u.deps.Users.Identities.List()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	day := runtime.DayKey(time.Now())
	storageMap := u.allTenantStorageBytes(r.Context())
	out := make([]map[string]any, 0, len(profiles))
	for _, p := range profiles {
		row := map[string]any{
			"user_id":                     p.UserID,
			"display_name":                p.DisplayName,
			"email":                       p.Email,
			"tokens_per_day":              p.TokensPerDay,
			"max_memory_bytes":            p.MaxMemoryBytes,
			"max_task_memory_bytes":       p.MaxTaskMemoryBytes,
			"max_storage_bytes":           p.MaxStorageBytes,
			"effective_max_storage_bytes": u.effectiveUserStorageCap(p.MaxStorageBytes),
			"daily_bandwidth_bytes_cap":   p.DailyBandwidthBytesCap,
			"daily_cpu_time_ms_cap":       p.DailyCPUTimeMSCap,
			"daily_memory_mb_min_cap":     p.DailyMemoryMBMinCap,
			"storage_bytes":               storageMap[p.UserID],
			"created_at":                  p.CreatedAt,
			"updated_at":                  p.UpdatedAt,
			"identities":                  len(p.Identities),
		}
		if u.deps.Users.Store != nil {
			if totals, err := u.deps.Users.Store.UsageForDay(p.UserID, day); err == nil {
				row["usage_today"] = totals
			}
		}
		if u.deps.Users.Quota != nil {
			if used, limit, inFlight, err := u.deps.Users.Quota.Status(p.UserID); err == nil {
				row["quota"] = map[string]any{"used": used, "limit": limit, "in_flight": inFlight}
			}
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"day": day, "users": out})
}

// handleUser is the profile detail: who they are, what they spent, what they
// own, and what the audit trail says they did.
func (u *UI) handleUser(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	id := r.PathValue("id")
	p, ok, err := u.deps.Users.Identities.Get(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such profile"})
		return
	}

	day := runtime.DayKey(time.Now())
	out := map[string]any{"profile": p, "day": day}

	if u.deps.Users.Store != nil {
		if totals, err := u.deps.Users.Store.UsageForDay(id, day); err == nil {
			out["usage_today"] = totals
		}
	}
	// The per-call detail exists only when usage.events is enabled, and it may
	// live on a log plane of its own; an empty answer is the honest one
	// otherwise.
	if u.deps.Users.Events != nil {
		if events, err := u.deps.Users.Events.UsageEvents(id, time.Now().AddDate(0, 0, -7), 50); err == nil {
			out["recent_calls"] = events
		}
	}
	if u.deps.Users.Journal != nil {
		if audit, err := u.deps.Users.Journal.ListMessages(r.Context(), runtime.JournalFilter{
			UserUUID: id, Limit: 50,
		}); err == nil {
			out["audit"] = audit
		}
	}
	if u.deps.Users.Quota != nil {
		if used, limit, inFlight, err := u.deps.Users.Quota.Status(id); err == nil {
			out["quota"] = map[string]any{"used": used, "limit": limit, "in_flight": inFlight}
		}
	}
	if u.deps.Users.Files != nil {
		if projects, err := u.deps.Users.Files.Projects(r.Context(), "user:"+id); err == nil {
			out["projects"] = projects
		}
	}
	out["storage_bytes"] = u.tenantStorageBytes(r.Context(), id)
	out["effective_max_storage_bytes"] = u.effectiveUserStorageCap(p.MaxStorageBytes)
	writeJSON(w, http.StatusOK, out)
}

// handleUserLimit sets a profile's own daily token and resource limits (0 =
// inherit the deployment default / unlimited).
func (u *UI) handleUserLimit(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	var req struct {
		TokensPerDay           *int64 `json:"tokens_per_day"`
		DailyLimitMicroUSD     *int64 `json:"daily_limit_micro_usd"`
		MaxMemoryBytes         *int64 `json:"max_memory_bytes"`
		MaxTaskMemoryBytes     *int64 `json:"max_task_memory_bytes"`
		MaxStorageBytes        *int64 `json:"max_storage_bytes"`
		DailyBandwidthBytesCap *int64 `json:"daily_bandwidth_bytes_cap"`
		DailyCPUTimeMSCap      *int64 `json:"daily_cpu_time_ms_cap"`
		DailyMemoryMBMinCap    *int64 `json:"daily_memory_mb_min_cap"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	upd := identity.ResourceLimitsUpdate{
		TokensPerDay:           req.TokensPerDay,
		DailyLimitMicroUSD:     req.DailyLimitMicroUSD,
		MaxMemoryBytes:         req.MaxMemoryBytes,
		MaxTaskMemoryBytes:     req.MaxTaskMemoryBytes,
		MaxStorageBytes:        req.MaxStorageBytes,
		DailyBandwidthBytesCap: req.DailyBandwidthBytesCap,
		DailyCPUTimeMSCap:      req.DailyCPUTimeMSCap,
		DailyMemoryMBMinCap:    req.DailyMemoryMBMinCap,
	}
	anySet := false
	for _, ptr := range []*int64{
		upd.TokensPerDay, upd.DailyLimitMicroUSD, upd.MaxMemoryBytes, upd.MaxTaskMemoryBytes,
		upd.MaxStorageBytes, upd.DailyBandwidthBytesCap, upd.DailyCPUTimeMSCap, upd.DailyMemoryMBMinCap,
	} {
		if ptr != nil {
			anySet = true
			if *ptr < 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limits must be >= 0 (0 = inherit the default)"})
				return
			}
		}
	}
	if !anySet {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one limit field must be specified"})
		return
	}
	id := r.PathValue("id")
	if err := u.deps.Users.Identities.UpdateResourceLimits(id, upd); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p, _, _ := u.deps.Users.Identities.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"profile": p})
}

// handleUserSettings sets a profile's per-user overrides: the model that
// person's turns run on, and a layer of instructions appended to the agent's
// own. An empty string clears an override and returns them to inheriting.
//
// The model is validated against the live registry rather than stored blindly.
// A name that resolves to nothing would otherwise fail *every* turn that person
// takes, at the provider call, long after this request returned — the operator
// setting it is the one who can act on the error, so they get it here.
//
// This is deliberately an operator surface and not part of /v1/users: which
// model a person runs on is a cost decision, not a preference they set on
// themselves.
func (u *UI) handleUserSettings(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	var req struct {
		Model              *string `json:"model"`
		InstructionsAppend *string `json:"instructions_append"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.Model == nil && req.InstructionsAppend == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "nothing to set: pass model or instructions_append (an empty string clears it)",
		})
		return
	}
	if req.Model != nil && *req.Model != "" {
		if u.deps.Models == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no models are configured"})
			return
		}
		if _, ok := u.deps.Models.List()[*req.Model]; !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "unknown model " + strconv.Quote(*req.Model) + ": it is not in the models registry",
			})
			return
		}
	}
	id := r.PathValue("id")
	if err := u.deps.Users.Identities.SetOverrides(id, req.Model, req.InstructionsAppend); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p, _, _ := u.deps.Users.Identities.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"profile": p})
}

// handleUserUnlink detaches a handle from a profile. The store refuses to
// remove the last one: that would leave the account unreachable.
func (u *UI) handleUserUnlink(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	var req struct {
		IdentityID string `json:"identity_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if req.IdentityID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "identity_id is required"})
		return
	}
	id := r.PathValue("id")
	if err := u.deps.Users.Identities.Unlink(id, req.IdentityID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p, _, _ := u.deps.Users.Identities.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"profile": p})
}

// handleInviteIssue mints a registration invite, for the invite-only mode where
// the operator hands out codes instead of opening registration.
func (u *UI) handleInviteIssue(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	code, err := u.deps.Users.Identities.IssueInvite(7 * 24 * time.Hour)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"invite":     code,
		"expires_in": "168h",
		"hint":       "the user redeems this at POST /v1/users/register with {\"invite\": \"...\"}",
	})
}

// handleUsage is the deployment-wide accounting view for one UTC day. The
// per-user page already answers "what did this person spend"; this is the
// tenant aggregation an operator or a billing export needs.
func (u *UI) handleUsage(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		u.handleCellUsage(w, r, cid)
		return
	}
	if u.deps.Users.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "the usage ledger is not wired on this instance")
		return
	}
	day := r.URL.Query().Get("day")
	if day == "" {
		day = runtime.DayKey(time.Now())
	}
	rows, err := u.deps.Users.Store.UsageDaily(day)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var input, output, calls, failed, costMicro, workerCPUMS, cpuTimeMS, wallTimeMS, memMBMS, ingressBytes, egressBytes int64
	for _, row := range rows {
		input += row.Input
		output += row.Output
		calls += row.Calls
		failed += row.Failed
		costMicro += row.CostMicroUSD
		workerCPUMS += row.WorkerCPUMS
		cpuTimeMS += row.CPUTimeMS
		wallTimeMS += row.WallTimeMS
		memMBMS += row.MemoryMBMS
		ingressBytes += row.SandboxIngressBytes
		egressBytes += row.SandboxEgressBytes
	}
	tenantStorage := u.allTenantStorageBytes(r.Context())
	tenants := map[string]bool{}
	for _, row := range rows {
		if row.UserID != "" {
			tenants[row.UserID] = true
		}
	}
	for uid, b := range tenantStorage {
		if b > 0 && uid != "" {
			tenants[uid] = true
		}
	}
	totalStorageBytes := u.totalStorageBytes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"day":  day,
		"rows": rows,
		"totals": map[string]any{
			"input":                        input,
			"output":                       output,
			"billable":                     input + output,
			"calls":                        calls,
			"failed":                       failed,
			"cost_micro_usd":               costMicro,
			"worker_cpu_ms":                workerCPUMS,
			"cpu_time_ms":                  cpuTimeMS,
			"wall_time_ms":                 wallTimeMS,
			"memory_mb_ms":                 memMBMS,
			"memory_mb_min":                runtime.MemoryMBMinFromMBMS(memMBMS),
			"sandbox_ingress_bytes":        ingressBytes,
			"sandbox_egress_bytes":         egressBytes,
			"sandbox_total_bytes":          ingressBytes + egressBytes,
			"storage_bytes":                totalStorageBytes,
			"storage_max_bytes":            u.instanceStorageCap(),
			"per_tenant_storage_max_bytes": u.perTenantStorageCap(),
		},
		"tenant_storage": tenantStorage,
		"tenants":        len(tenants),
	})
}

// handleUserExport returns everything the engine can attribute to one profile
// as a single JSON document. It is the export half of tenant lifecycle; the
// delete endpoint is the other half.
func (u *UI) handleUserExport(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	id := r.PathValue("id")
	p, ok, err := u.deps.Users.Identities.Get(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no such profile")
		return
	}
	out := map[string]any{"exported_at": time.Now().UTC().Format(time.RFC3339), "profile": p}
	if u.deps.Users.Store != nil {
		if history, err := u.deps.Users.Store.UsageHistory(id, 90); err == nil {
			out["usage_history"] = history
		}
	}
	if u.deps.Users.Events != nil {
		if events, err := u.deps.Users.Events.UsageEvents(id, time.Now().AddDate(0, 0, -90), 5000); err == nil {
			out["usage_events"] = events
		}
	}
	if u.deps.Users.Journal != nil {
		if audit, err := u.deps.Users.Journal.ListMessages(r.Context(), runtime.JournalFilter{UserUUID: id, Limit: 5000}); err == nil {
			out["audit"] = audit
		}
	}
	if u.deps.Users.Files != nil {
		if projects, err := u.deps.Users.Files.Projects(r.Context(), "user:"+id); err == nil {
			out["projects"] = projects
		}
	}
	out["storage_bytes"] = u.tenantStorageBytes(r.Context(), id)
	out["effective_max_storage_bytes"] = u.effectiveUserStorageCap(p.MaxStorageBytes)
	if u.deps.Creds != nil {
		if refs, err := u.deps.Creds.List(r.Context(), id); err == nil {
			out["credentials"] = refs
		}
	}
	safeID := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, id)
	if safeID == "" {
		safeID = "export"
	}
	if cd := mime.FormatMediaType("attachment", map[string]string{"filename": "sandclave-user-" + safeID + ".json"}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleUserDelete is the destructive half of tenant lifecycle. It requires an
// explicit confirm value so a mistyped URL cannot erase an account, and it
// removes the profile, handles, tokens, credentials, usage, journal and file
// metadata. Memory rows follow their store's retention; content-addressed
// blobs are reclaimed by the file GC once no tree references them.
func (u *UI) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	if !u.usersAvailable(w) {
		return
	}
	id := r.PathValue("id")
	confirm := r.URL.Query().Get("confirm")
	if confirm != id && confirm != "true" {
		writeErr(w, http.StatusBadRequest, "refusing to delete: pass ?confirm="+id)
		return
	}
	if _, ok, err := u.deps.Users.Identities.Get(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeErr(w, http.StatusNotFound, "no such profile")
		return
	}
	// Remove the data first and the identity last: if a store refuses, the
	// profile is still there and the operator can retry, rather than a deleted
	// account whose data survived.
	if u.deps.Users.Purge != nil {
		if err := u.deps.Users.Purge.DeleteUserData(r.Context(), id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if u.deps.Users.Media != nil {
		if _, err := u.deps.Users.Media.PurgeScope(r.Context(), "user:"+id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if u.deps.Creds != nil {
		if err := u.deps.Creds.DeleteUser(r.Context(), id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := u.deps.Users.Identities.Delete(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	operator := r.Header.Get("X-Operator")
	if operator == "" {
		operator = "admin-token"
	}
	slog.Info("tenant deleted", "user_id", id, "operator", operator)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": id,
		"note":    "memory rows follow their store retention; content-addressed blobs are reclaimed by the file GC",
	})
}
