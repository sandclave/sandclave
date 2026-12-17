// Package adminapi serves the headless operator and Sandclave Studio JSON/SSE
// API mounted under /admin/api/* on the admin server (internal/core/metrics).
// It covers runtime state, metrics, log tailing, hot model and agent
// management, config validation/editing, users, tenancy, credentials, channels,
// safety, memory profiles, and the Studio playground/trace broker.
//
// Security posture: every route requires the admin bearer token (mounted with
// requireAuth=true). Secrets are write-only — list endpoints return metadata
// and last-4 fingerprints, never values.
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/bundle"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/execguard"
	"github.com/sandclave/sandclave/internal/core/fleet"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/core/tenancy"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

// Deps are the runtime handles the admin API needs. All are wired in main;
// Creds and Logs may be nil (credentials disabled / log tail off).
type Deps struct {
	StudioShell func() (status, issue string)
	ConfigPath  string
	// ConfigDir is set instead of ConfigPath when the instance runs from a
	// config directory: such an instance has several fragments
	// rather than one file, so the Config tab and the model persist/revert
	// paths — all of which swap a single file — report a named reason instead
	// of editing the wrong one.
	ConfigDir string
	Cfg       *config.Config
	Models    *llm.Manager
	History   *metrics.History
	Creds     *credentials.Store
	Logs      *LogRing
	Snapshot  func() ([]supervisor.SessionStatus, int, int)
	Version   string
	StartedAt time.Time

	// Agents is the runtime agent registry, and BuildAgent resolves a
	// configured agent into a supervisor definition with the same recipe
	// boot uses — injected because that recipe closes over the memory, tool
	// and metering wiring that lives in main. Either nil means the console
	// was built without agent control; the routes answer 503 with a named
	// reason instead of panicking.
	Agents            *supervisor.Supervisor
	BuildAgent        func(name string, a config.Agent) (*supervisor.AgentDef, error)
	BuildSpawnProfile func(name string, p config.SpawnProfile) (*supervisor.SpawnTemplate, error)

	// Instance identifies this process in a fleet: the lease owner id, which is
	// how the console (and the lease table) tell one instance from another.
	Instance string

	// Region names where this instance runs (runtime.region), empty when the
	// deployment has no regions. It is what an operator — or a load balancer
	// reading this endpoint — needs to know to send a session's traffic to the
	// region that owns it.
	Region string

	// Topology is the deployment tier ("single" or "regional"), and Zone is the
	// optional availability-zone label inside a region. Both are reported so an
	// operator can tell a fleet from a lone process without reading the config.
	Topology string
	Zone     string

	// Instances lists the live instance registry: every process currently using
	// this runtime store. Nil means the console was built without a registry
	// (tests, or a boot that has not opened the store yet) and the field is
	// reported empty rather than failing the whole state call.
	Instances func(context.Context) ([]fleet.Instance, error)

	// Bundle is the full-fidelity user migration service: profile, memory,
	// files and re-encrypted credentials, for moving one person between
	// regional cells. Nil answers 503 with a named reason.
	Bundle *bundle.Service

	// Users is the per-user surface: profiles, the usage ledger and the message
	// journal (both live in the runtime store), the quota, and the file store.
	// Each nil handle degrades with a named reason rather than a blank answer.
	Users UserDeps

	// Tenancy is the groups/pools/grants registry. Nil means the console was
	// built without tenancy; those routes answer 503 with a named reason.
	Tenancy *tenancy.Registry

	// Studio is the standalone app's engine side (trace rings + playground
	// correlation); Workspace is where its builder persists agents. Nil means
	// /admin/api/studio answers 503 with a named reason.
	Studio                  *studio.Broker
	Workspace               *studio.Workspace
	Projects                *studio.ProjectStore
	Channels                *studio.Channels
	Safety                  *studio.Safety
	Memory                  *studio.Memory
	Plugins                 *studio.Plugins
	Media                   *media.Service
	Guard                   *execguard.Store
	Journal                 runtime.Journal
	ResolveSecret           func(ctx context.Context, raw string) (string, bool)
	StudioCatalog           func() studio.Catalog
	WorkerQueue             *workerqueue.Store
	OnConfigMutated         func(author, summary string)
	Cells                   *cells.Store
	CellsCfg                config.CellsConfig
	BuildCellAgent          func(ctx context.Context, cellID, name string, a config.Agent, loopSrc, instrSrc string) (*supervisor.AgentDef, error)
	BuildCellAgentBundle    func(ctx context.Context, cellID, name string, a config.Agent, loopSrc string, loopFiles map[string]string, loopEntry, instrSrc string) (*supervisor.AgentDef, error)
	BuildCellSpawnProfile   func(ctx context.Context, cellID, name string, p config.SpawnProfile, loopSrc string, loopFiles map[string]string, loopEntry, instrSrc string) (*supervisor.SpawnTemplate, error)
	OnCellChannelMutated    func(ctx context.Context, cellID, channelID string)
	DeleteCellFiles         func(ctx context.Context, cellID string) error
	DeleteCellRuntime       func(ctx context.Context, cellID string) error
	DeleteCellMemory        func(ctx context.Context, cellID string) error
	OnCellDeleted           func(ctx context.Context, cellID string)
	PublicURL               string
	ConfigStore             string
	NetPolicy               netguard.Policy
	CellHTTPClient          func(ctx context.Context, cellID string) *http.Client
	Restart                 func() error
	TelegramManager         *telegram.Manager
	TestTelegramToken       func(ctx context.Context, token, apiBase string) (telegram.BotInfo, error)
	RegisterTelegramWebhook func(ctx context.Context, token, hookURL, secretToken string) error
	DeleteTelegramWebhook   func(ctx context.Context, token string) error
}

// UI serves the authenticated /admin/api/* endpoints used by Sandclave Studio
// and automation clients.
type UI struct {
	channelTestHTTP *http.Client
	studioWrites    sync.RWMutex // serialize managed bundle reads with staging and persistence
	deps            Deps

	// studioApplied is the definition the builder applied live, per agent.
	// The boot config in Deps.Cfg is a snapshot from startup, so without this
	// a reload after Apply would show the pre-edit definition. It is
	// process-local on purpose: a restart falls back to the config or the
	// persisted fragment, which is the truth at that point.
	mu                 sync.Mutex
	studioApplied      map[string]config.Agent
	studioAppliedSpawn map[string]config.SpawnProfile
	restarting         atomic.Bool
}

func New(d Deps) *UI { return &UI{deps: d} }

// API routes /admin/api/*. Mount with requireAuth=true on the admin server.
func (u *UI) API() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/api/state", u.handleState)
	mux.HandleFunc("POST /admin/api/runtime/restart", u.hostOnly(u.handleRuntimeRestart))
	mux.HandleFunc("GET /admin/api/models", u.handleModelsList)
	mux.HandleFunc("PUT /admin/api/models/{name}", u.handleModelUpsert)
	mux.HandleFunc("DELETE /admin/api/models/{name}", u.handleModelRemove)
	mux.HandleFunc("POST /admin/api/models/{name}/test", u.handleModelTest)
	mux.HandleFunc("POST /admin/api/models/persist", u.handleModelsPersist)
	mux.HandleFunc("POST /admin/api/models/revert", u.handleModelsRevert)
	mux.HandleFunc("GET /admin/api/agents", u.handleAgentsList)
	mux.HandleFunc("PUT /admin/api/agents/{name}", u.hostOnly(u.handleAgentUpsert))
	mux.HandleFunc("DELETE /admin/api/agents/{name}", u.hostOnly(u.handleAgentRemove))
	mux.HandleFunc("GET /admin/api/groups", u.hostOnly(u.handleGroupsList))
	mux.HandleFunc("POST /admin/api/groups", u.hostOnly(u.handleGroupCreate))
	mux.HandleFunc("GET /admin/api/groups/{id}", u.hostOnly(u.handleGroupGet))
	mux.HandleFunc("POST /admin/api/groups/{id}/members", u.hostOnly(u.handleGroupAddMember))
	mux.HandleFunc("DELETE /admin/api/groups/{id}/members/{user}", u.hostOnly(u.handleGroupRemoveMember))
	mux.HandleFunc("PUT /admin/api/groups/{id}/master", u.hostOnly(u.handleGroupSetMaster))
	mux.HandleFunc("DELETE /admin/api/groups/{id}", u.hostOnly(u.handleGroupDisband))
	mux.HandleFunc("GET /admin/api/pools", u.hostOnly(u.handlePoolsList))
	mux.HandleFunc("POST /admin/api/pools", u.hostOnly(u.handlePoolCreate))
	mux.HandleFunc("DELETE /admin/api/pools/{id}", u.hostOnly(u.handlePoolDelete))
	mux.HandleFunc("GET /admin/api/pools/{id}/grants", u.hostOnly(u.handlePoolGrants))
	mux.HandleFunc("PUT /admin/api/pools/{id}/grants", u.hostOnly(u.handlePoolSetGrant))
	mux.HandleFunc("DELETE /admin/api/pools/{id}/grants", u.hostOnly(u.handlePoolRemoveGrant))
	mux.HandleFunc("GET /admin/api/config", u.hostOnly(u.handleConfigGet))
	mux.HandleFunc("POST /admin/api/config/validate", u.hostOnly(u.handleConfigValidate))
	mux.HandleFunc("POST /admin/api/config/save", u.hostOnly(u.handleConfigSave))
	mux.HandleFunc("GET /admin/api/metrics", u.hostOnly(u.handleMetrics))
	mux.HandleFunc("GET /admin/api/logs", u.hostOnly(u.handleLogs))
	mux.HandleFunc("GET /admin/api/credentials/users", u.handleCredentialUsers)
	mux.HandleFunc("GET /admin/api/credentials", u.handleStudioCredentials)
	mux.HandleFunc("POST /admin/api/credentials", u.handleStudioCredentialPut)
	mux.HandleFunc("DELETE /admin/api/credentials", u.handleStudioCredentialDelete)
	// Per-user profiles: who they are, what they spent, what they own, and what
	// they did.
	mux.HandleFunc("GET /admin/api/users", u.hostOnly(u.handleUsers))
	mux.HandleFunc("GET /admin/api/users/{id}", u.hostOnly(u.handleUser))
	mux.HandleFunc("POST /admin/api/users/{id}/limit", u.hostOnly(u.handleUserLimit))
	mux.HandleFunc("PUT /admin/api/users/{id}/settings", u.hostOnly(u.handleUserSettings))
	mux.HandleFunc("POST /admin/api/users/{id}/unlink", u.hostOnly(u.handleUserUnlink))
	mux.HandleFunc("POST /admin/api/users/invites", u.hostOnly(u.handleInviteIssue))
	mux.HandleFunc("GET /admin/api/users/{id}/export", u.hostOnly(u.handleUserExport))
	mux.HandleFunc("GET /admin/api/users/{id}/bundle", u.hostOnly(u.handleUserBundle))
	mux.HandleFunc("POST /admin/api/users/import", u.hostOnly(u.handleUserImport))
	mux.HandleFunc("DELETE /admin/api/users/{id}", u.hostOnly(u.handleUserDelete))
	mux.HandleFunc("GET /admin/api/usage", u.handleUsage)

	// Studio (standalone builder/playground/trace app).
	mux.HandleFunc("GET /admin/api/studio/catalog", u.handleStudioCatalog)
	mux.HandleFunc("GET /admin/api/studio/agents", u.handleStudioAgents)
	mux.HandleFunc("POST /admin/api/studio/agents", func(w http.ResponseWriter, r *http.Request) {
		if cid := cellIDFromReq(r); cid != "" {
			u.handleCellStudioAgentPut(w, r, cid)
			return
		}
		writeErr(w, http.StatusForbidden, "agent import requires a virtual cell token")
	})
	mux.HandleFunc("GET /admin/api/studio/agents/{name}", u.handleStudioAgentGet)
	mux.HandleFunc("POST /admin/api/studio/agents/validate", u.handleStudioValidate)
	mux.HandleFunc("PUT /admin/api/studio/agents/{name}", u.handleStudioAgentPut)
	mux.HandleFunc("PUT /admin/api/studio/agents/{name}/scenarios/{id}", u.handleStudioScenarioPut)
	mux.HandleFunc("DELETE /admin/api/studio/agents/{name}", u.handleStudioAgentDelete)
	mux.HandleFunc("GET /admin/api/studio/projects", u.handleStudioProjectsList)
	mux.HandleFunc("POST /admin/api/studio/projects", u.handleStudioProjectCreate)
	mux.HandleFunc("GET /admin/api/studio/projects/{name}", u.handleStudioProjectGet)
	mux.HandleFunc("PUT /admin/api/studio/projects/{name}", u.handleStudioProjectPut)
	mux.HandleFunc("DELETE /admin/api/studio/projects/{name}", u.handleStudioProjectDelete)
	mux.HandleFunc("POST /admin/api/studio/chat", u.handleStudioChat)
	mux.HandleFunc("GET /admin/api/studio/threads", u.handleStudioThreads)
	mux.HandleFunc("POST /admin/api/studio/threads/{thread}/stop", u.handleStudioStopThread)
	mux.HandleFunc("GET /admin/api/studio/trace/stream", u.handleStudioTraceStream)
	mux.HandleFunc("GET /admin/api/studio/trace/{agent}/{thread}", u.handleStudioTrace)
	mux.HandleFunc("POST /admin/api/studio/loop/test", u.handleStudioLoopTest)
	mux.HandleFunc("GET /admin/api/studio/media/{handle}", u.handleStudioMedia)
	mux.HandleFunc("GET /admin/api/studio/channels", u.handleStudioChannels)
	mux.HandleFunc("POST /admin/api/studio/channels/validate", u.handleStudioChannelValidate)
	mux.HandleFunc("POST /admin/api/studio/channels", u.handleStudioChannelCreate)
	mux.HandleFunc("PUT /admin/api/studio/channels/{index}", u.handleStudioChannelPut)
	mux.HandleFunc("DELETE /admin/api/studio/channels/{index}", u.handleStudioChannelDelete)
	mux.HandleFunc("GET /admin/api/studio/safety", u.handleStudioSafety)
	mux.HandleFunc("POST /admin/api/studio/safety/validate", u.handleStudioSafetyValidate)
	mux.HandleFunc("POST /admin/api/studio/safety/profiles", u.handleStudioSafetyProfileCreate)
	mux.HandleFunc("PUT /admin/api/studio/safety/profiles/{name}", u.handleStudioSafetyProfilePut)
	mux.HandleFunc("DELETE /admin/api/studio/safety/profiles/{name}", u.handleStudioSafetyProfileDelete)
	mux.HandleFunc("POST /admin/api/studio/safety/classifiers", u.handleStudioSafetyClassifierCreate)
	mux.HandleFunc("PUT /admin/api/studio/safety/classifiers/{name}", u.handleStudioSafetyClassifierPut)
	mux.HandleFunc("DELETE /admin/api/studio/safety/classifiers/{name}", u.handleStudioSafetyClassifierDelete)
	mux.HandleFunc("POST /admin/api/studio/safety/script-filters", u.handleStudioSafetyScriptFilterCreate)
	mux.HandleFunc("PUT /admin/api/studio/safety/script-filters/{name}", u.handleStudioSafetyScriptFilterPut)
	mux.HandleFunc("DELETE /admin/api/studio/safety/script-filters/{name}", u.handleStudioSafetyScriptFilterDelete)
	mux.HandleFunc("GET /admin/api/studio/memory", u.handleStudioMemory)
	mux.HandleFunc("POST /admin/api/studio/memory/validate", u.handleStudioMemoryValidate)
	mux.HandleFunc("POST /admin/api/studio/memory/profiles", u.handleStudioMemoryProfileCreate)
	mux.HandleFunc("PUT /admin/api/studio/memory/profiles/{name}", u.handleStudioMemoryProfilePut)
	mux.HandleFunc("DELETE /admin/api/studio/memory/profiles/{name}", u.handleStudioMemoryProfileDelete)
	mux.HandleFunc("POST /admin/api/studio/memory/backends", u.hostOnly(u.handleStudioMemoryBackendCreate))
	mux.HandleFunc("PUT /admin/api/studio/memory/backends/{name}", u.hostOnly(u.handleStudioMemoryBackendPut))
	mux.HandleFunc("DELETE /admin/api/studio/memory/backends/{name}", u.hostOnly(u.handleStudioMemoryBackendDelete))
	mux.HandleFunc("GET /admin/api/studio/plugins", u.handleStudioPlugins)
	mux.HandleFunc("POST /admin/api/studio/plugins/validate", u.handleStudioPluginValidate)
	mux.HandleFunc("PUT /admin/api/studio/plugins/builtins/{name}", u.hostOnly(u.handleStudioBuiltinPut))
	mux.HandleFunc("DELETE /admin/api/studio/plugins/builtins/{name}", u.hostOnly(u.handleStudioBuiltinDelete))
	mux.HandleFunc("POST /admin/api/studio/plugins/packages", u.handleStudioPackageCreate)
	mux.HandleFunc("DELETE /admin/api/studio/plugins/packages/{name}", u.handleStudioPackageDelete)
	mux.HandleFunc("PUT /admin/api/studio/plugins/packages/{name}/files/{file}", u.handleStudioPackageFilePut)
	mux.HandleFunc("DELETE /admin/api/studio/plugins/packages/{name}/files/{file}", u.handleStudioPackageFileDelete)
	mux.HandleFunc("POST /admin/api/studio/channels/{index}/rotate-token", u.handleStudioChannelRotateToken)
	mux.HandleFunc("POST /admin/api/studio/channels/telegram/test", u.handleStudioTelegramTest)
	mux.HandleFunc("POST /admin/api/studio/channels/telegram/managed/init", u.handleStudioTelegramManagedInit)
	mux.HandleFunc("GET /admin/api/studio/channels/telegram/managed/claims/{id}", u.handleStudioTelegramManagedClaim)
	mux.HandleFunc("POST /admin/api/studio/channels/qq/test", u.hostOnly(u.handleStudioQQTest))
	mux.HandleFunc("POST /admin/api/studio/channels/feishu/test", u.hostOnly(u.handleStudioFeishuTest))
	mux.HandleFunc("POST /admin/api/studio/channels/discord/test", u.hostOnly(u.handleStudioDiscordTest))
	mux.HandleFunc("POST /admin/api/studio/channels/slack/test", u.hostOnly(u.handleStudioSlackTest))
	mux.HandleFunc("POST /admin/api/studio/channels/onebot11/test", u.hostOnly(u.handleStudioOneBot11Test))
	mux.HandleFunc("POST /admin/api/studio/channels/onebot12/test", u.hostOnly(u.handleStudioOneBot12Test))
	mux.HandleFunc("POST /admin/api/studio/channels/email/test", u.hostOnly(u.handleStudioEmailTest))
	mux.HandleFunc("GET /admin/api/studio/events", u.handleStudioEvents)
	mux.HandleFunc("GET /admin/api/studio/session-trace", u.handleStudioSessionTrace)
	mux.HandleFunc("GET /admin/api/studio/approvals", u.handleStudioApprovals)
	mux.HandleFunc("POST /admin/api/studio/approvals/{id}/decision", u.handleStudioApprovalDecision)
	mux.HandleFunc("GET /admin/api/workers", u.hostOnly(u.handleWorkersList))
	mux.HandleFunc("GET /admin/api/worker-tokens", u.hostOnly(u.handleWorkerTokensList))
	mux.HandleFunc("POST /admin/api/worker-tokens", u.hostOnly(u.handleWorkerTokenCreate))
	mux.HandleFunc("DELETE /admin/api/worker-tokens/{id}", u.hostOnly(u.handleWorkerTokenDelete))

	// Virtual cells control plane (root operator only).
	mux.HandleFunc("GET /admin/api/cells", u.hostOnly(u.handleCellsList))
	mux.HandleFunc("POST /admin/api/cells", u.hostOnly(u.handleCellCreate))
	mux.HandleFunc("GET /admin/api/cells/{id}", u.hostOnly(u.handleCellGet))
	mux.HandleFunc("PUT /admin/api/cells/{id}", u.hostOnly(u.handleCellUpdate))
	mux.HandleFunc("DELETE /admin/api/cells/{id}", u.hostOnly(u.handleCellDelete))
	mux.HandleFunc("GET /admin/api/cells/{id}/tokens", u.hostOnly(u.handleCellTokensList))
	mux.HandleFunc("POST /admin/api/cells/{id}/tokens", u.hostOnly(u.handleCellTokenMint))
	mux.HandleFunc("DELETE /admin/api/cells/{id}/tokens/{tid}", u.hostOnly(u.handleCellTokenRevoke))
	mux.HandleFunc("POST /admin/api/cells/{id}/channels/telegram/managed", u.hostOnly(u.handleHostCellTelegramManaged))
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func (u *UI) notifyConfigMutated(author, summary string) {
	if u.deps.OnConfigMutated != nil {
		u.deps.OnConfigMutated(author, summary)
	}
}

// handleState is the dashboard payload: identity, uptime, sessions, and the
// configured agents/channels (names and wiring only — no secrets).
func (u *UI) handleState(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		u.handleCellState(w, r, cid)
		return
	}
	d := u.deps
	agents := []map[string]any{}
	if d.Agents != nil {
		liveAgents := d.Agents.Agents()
		names := make([]string, 0, len(liveAgents))
		for name, def := range liveAgents {
			if def == nil || def.SpawnTemplate != nil {
				continue
			}
			names = append(names, name)
		}
		// Keep stable sorted order.
		for i := 1; i < len(names); i++ {
			for j := i; j > 0 && names[j] < names[j-1]; j-- {
				names[j], names[j-1] = names[j-1], names[j]
			}
		}
		for _, name := range names {
			def := liveAgents[name]
			model := ""
			if def.Info != nil {
				model = def.Info.Model
			}
			loop := def.LoopFile
			if loop == "" && d.Cfg != nil {
				loop = d.Cfg.Agents[name].Loop
			}
			agents = append(agents, map[string]any{
				"name":       name,
				"model":      model,
				"loop":       loop,
				"persistent": def.Persistent,
			})
		}
	} else if d.Cfg != nil {
		for name, a := range d.Cfg.Agents {
			agents = append(agents, map[string]any{
				"name":       name,
				"model":      a.Model,
				"loop":       a.Loop,
				"persistent": a.Persistent,
			})
		}
	}
	channels := []map[string]any{}
	for i, ch := range d.Cfg.Gateway.Channels {
		name := ch.Name
		if name == "" {
			name = ch.Type
		}
		channels = append(channels, map[string]any{
			"name":          name,
			"type":          ch.Type,
			"agent":         ch.Agent,
			"path":          ch.Path,
			"media_enabled": len(ch.Media.Allow) > 0,
			"index":         i,
		})
	}
	var rows []supervisor.SessionStatus
	var active, idle int
	if d.Snapshot != nil {
		rows, active, idle = d.Snapshot()
	}
	sessions := []map[string]any{}
	for _, s := range rows {
		sessions = append(sessions, map[string]any{
			"session_id": s.SessionID,
			"agent":      s.Agent,
			"parent_id":  s.ParentID,
			"busy":       s.Busy,
		})
	}
	// config_path reports what this instance actually runs from — a config
	// file, or the directory whose fragments it was built from. Reporting the
	// -config default in both cases is what made a config-directory instance look
	// like it was reading a file that does not exist.
	configPath := d.ConfigPath
	if d.ConfigDir != "" {
		configPath = d.ConfigDir
	}
	// The live registry, with this instance marked and peers whose config epoch
	// differs flagged: two instances of one fleet on different configs is the
	// difference an operator cannot see from a single console otherwise.
	instances := []map[string]any{}
	if d.Instances != nil {
		live, err := d.Instances(r.Context())
		if err == nil {
			for _, in := range live {
				instances = append(instances, map[string]any{
					"owner":                in.Owner,
					"region":               in.Region,
					"zone":                 in.Zone,
					"version":              in.Version,
					"topology":             in.Topology,
					"config_epoch":         in.ConfigEpoch,
					"config_epoch_differs": in.ConfigEpoch != d.Cfg.Epoch,
					"started_at":           in.StartedAt,
					"last_seen":            in.LastSeen,
					"self":                 in.Owner == d.Instance,
				})
			}
		}
	}
	topology := d.Topology
	if topology == "" {
		topology = "single"
	}
	configStore := d.ConfigStore
	if configStore == "" {
		configStore = "file"
	}
	state := map[string]any{
		"ok":                  true,
		"version":             d.Version,
		"started_at":          d.StartedAt.Unix(),
		"uptime_s":            int64(time.Since(d.StartedAt).Seconds()),
		"config_path":         configPath,
		"config_epoch":        d.Cfg.Epoch,
		"config_store":        configStore,
		"can_restart":         d.Restart != nil,
		"instance":            d.Instance,
		"region":              d.Region,
		"topology":            topology,
		"zone":                d.Zone,
		"instances":           instances,
		"agents":              agents,
		"channels":            channels,
		"sessions":            sessions,
		"sessions_active":     active,
		"sessions_idle":       idle,
		"credentials_enabled": d.Creds != nil,
		// Host administration only. Report the running services, not a file
		// whose settings may still be waiting for a restart.
		"administration": map[string]any{
			"identity":     d.Users.Identities != nil,
			"tenancy":      d.Tenancy != nil,
			"bundles":      d.Users.Identities != nil && d.Bundle != nil,
			"users_api":    d.Users.Identities != nil && d.Cfg.Runtime.Users.Enabled,
			"registration": d.Cfg.Runtime.Users.RegistrationMode(),
		},
		"storage": map[string]any{
			"used_bytes":           u.totalStorageBytes(r.Context()),
			"max_bytes":            u.instanceStorageCap(),
			"per_tenant_max_bytes": u.perTenantStorageCap(),
			"scope":                "instance",
		},
	}
	if d.Studio != nil && d.Studio.LocalTraceDetails() {
		state["studio_trace_details"] = true
		state["studio_trace_details_default"] = d.Studio.TraceDetailsDefault()
	}
	if d.StudioShell != nil {
		if status, issue := d.StudioShell(); status != "" {
			state["studio_shell"] = status
			if issue != "" {
				state["studio_shell_issue"] = issue
			}
		}
	}
	writeJSON(w, http.StatusOK, state)
}

// handleRuntimeRestart triggers a clean drain and in-place re-exec of the
// host Sandclave runtime. Requires explicit {"confirm": true} in the request
// body and is blocked in virtual-cell scope via hostOnly.
func (u *UI) handleRuntimeRestart(w http.ResponseWriter, r *http.Request) {
	if u.deps.Restart == nil {
		writeErr(w, http.StatusServiceUnavailable, "runtime restart is not available")
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || !body.Confirm {
		writeErr(w, http.StatusBadRequest, `restart requires {"confirm":true}`)
		return
	}
	if !u.restarting.CompareAndSwap(false, true) {
		writeErr(w, http.StatusConflict, "runtime restart already in progress")
		return
	}
	if err := u.deps.Restart(); err != nil {
		u.restarting.Store(false)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":         true,
		"restarting": true,
	})
}

// handleMetrics returns the sampled counter series for sparklines plus the
// latest values for gauges.
func (u *UI) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if u.deps.History == nil {
		writeErr(w, http.StatusServiceUnavailable, "metrics history not enabled")
		return
	}
	series := u.deps.History.All()
	latest := map[string]int64{}
	for name, pts := range series {
		if len(pts) > 0 {
			latest[name] = pts[len(pts)-1].Value
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "series": series, "latest": latest})
}

// handleCredentialUsers lists the user UUIDs holding credentials, so the UI
// can offer per-user browsing without knowing UUIDs out of band.
func (u *UI) handleCredentialUsers(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cid); !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "users": []string{}})
		return
	}
	if u.deps.Creds == nil {
		writeErr(w, http.StatusServiceUnavailable, "credentials not enabled")
		return
	}
	users, err := u.deps.Creds.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "users": users})
}
