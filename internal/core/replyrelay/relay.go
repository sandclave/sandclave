// Package replyrelay relays synchronous channel replies, streaming deltas,
// approvals, and Studio trace events back to the ingress instance that holds the
// caller's open HTTP/WebSocket connection when a session executes on a peer pod.
package replyrelay

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

const (
	pgNotifyChannel = "reply_events"
	defaultTTL      = 5 * time.Minute
)

// Event kinds carried across instances.
const (
	KindDeliver     = "deliver"
	KindReply       = "reply"
	KindDelta       = "delta"
	KindEndTurn     = "end_turn"
	KindApproval    = "approval"
	KindStudioTrace = "studio_trace"
)

// Event is a single relayed reply or trace item bound for TargetOwner.
type Event struct {
	ID          string
	Seq         int64
	TargetOwner string
	Channel     string
	ReplyTo     string
	Kind        string
	Payload     string
	CreatedAt   int64
	ExpiresAt   int64
}

var ddl = []string{
	`CREATE TABLE IF NOT EXISTS reply_events (
		id           TEXT PRIMARY KEY,
		seq          BIGINT NOT NULL,
		target_owner TEXT NOT NULL,
		channel      TEXT NOT NULL,
		reply_to     TEXT NOT NULL,
		kind         TEXT NOT NULL,
		payload      TEXT NOT NULL,
		created_at   BIGINT NOT NULL,
		expires_at   BIGINT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_reply_events_target_seq ON reply_events (target_owner, seq)`,
	`CREATE INDEX IF NOT EXISTS idx_reply_events_expires ON reply_events (expires_at)`,
}

// Relay stores and receives cross-instance reply events via storedb and (on
// PostgreSQL) a dedicated LISTEN/NOTIFY connection.
type Relay struct {
	db           *storedb.DB
	target       string
	backend      string
	localOwner   string
	pollInterval time.Duration
	ttl          time.Duration
	seqCounter   atomic.Int64
	log          *slog.Logger
	now          func() time.Time
}

// Open initializes the reply_events table on target and returns a Relay for localOwner.
func Open(target, localOwner string, log *slog.Logger) (*Relay, error) {
	db, err := storedb.Open(target)
	if err != nil {
		return nil, fmt.Errorf("replyrelay: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, stmt := range ddl {
		if err := db.ExecDDL(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("replyrelay schema: %w", err)
		}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Relay{
		db:           db,
		target:       target,
		backend:      storedb.BackendFor(target),
		localOwner:   localOwner,
		pollInterval: 100 * time.Millisecond,
		ttl:          defaultTTL,
		log:          log.With("module", "replyrelay", "owner", localOwner),
		now:          time.Now,
	}, nil
}

// SetPollInterval overrides the poll fallback cadence (used by tests).
func (r *Relay) SetPollInterval(d time.Duration) {
	if d > 0 {
		r.pollInterval = d
	}
}

// Close releases the underlying storedb reference.
func (r *Relay) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

func (r *Relay) nextSeq(now time.Time) int64 {
	return now.UnixMicro()*1000 + (r.seqCounter.Add(1) % 1000)
}

// Publish writes one relay event and notifies the target owner (on PostgreSQL).
func (r *Relay) Publish(ctx context.Context, targetOwner, channel, replyTo, kind, payload string) error {
	if r == nil || targetOwner == "" {
		return fmt.Errorf("replyrelay: target_owner is required")
	}
	now := r.now()
	id := "re-" + uuid.NewString()
	seq := r.nextSeq(now)
	created := now.UnixMilli()
	expires := now.Add(r.ttl).UnixMilli()
	_, err := r.db.Exec(ctx, `
		INSERT INTO reply_events (id, seq, target_owner, channel, reply_to, kind, payload, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, seq, targetOwner, channel, replyTo, kind, payload, created, expires)
	if err != nil {
		return fmt.Errorf("replyrelay publish: %w", err)
	}
	if r.backend == storedb.BackendPostgres {
		_, _ = r.db.Exec(ctx, `SELECT pg_notify(?, ?)`, pgNotifyChannel, targetOwner)
	}
	return nil
}

// PublishJSON marshals payloadVal to JSON and publishes the event.
func (r *Relay) PublishJSON(ctx context.Context, targetOwner, channel, replyTo, kind string, payloadVal any) error {
	raw, err := json.Marshal(payloadVal)
	if err != nil {
		return err
	}
	return r.Publish(ctx, targetOwner, channel, replyTo, kind, string(raw))
}

// Start runs the receive loop for r.localOwner until ctx is cancelled, invoking
// onEvent in sequence order for every newly arrived event.
func (r *Relay) Start(ctx context.Context, onEvent func(Event)) {
	notifyCh := make(chan string, 32)
	if r.backend == storedb.BackendPostgres {
		go r.listenPostgres(ctx, notifyCh)
	}
	pollTick := time.NewTicker(r.pollInterval)
	sweepTick := time.NewTicker(time.Minute)
	defer pollTick.Stop()
	defer sweepTick.Stop()

	drain := func() {
		r.drainBatch(ctx, onEvent)
	}
	drain()

	for {
		select {
		case <-ctx.Done():
			return
		case target := <-notifyCh:
			if target == "" || target == r.localOwner {
				drain()
			}
		case <-pollTick.C:
			drain()
		case <-sweepTick.C:
			_, _ = r.db.Exec(ctx, `DELETE FROM reply_events WHERE expires_at < ?`, r.now().UnixMilli())
		}
	}
}

func (r *Relay) drainBatch(ctx context.Context, onEvent func(Event)) {
	rows, err := r.db.Query(ctx, `
		SELECT id, seq, target_owner, channel, reply_to, kind, payload, created_at, expires_at
		FROM reply_events
		WHERE target_owner = ?
		ORDER BY seq ASC
		LIMIT 100`, r.localOwner)
	if err != nil {
		return
	}
	var batch []Event
	for rows.Next() {
		var ev Event
		if scanErr := rows.Scan(&ev.ID, &ev.Seq, &ev.TargetOwner, &ev.Channel, &ev.ReplyTo, &ev.Kind, &ev.Payload, &ev.CreatedAt, &ev.ExpiresAt); scanErr == nil {
			batch = append(batch, ev)
		}
	}
	rows.Close()

	for _, ev := range batch {
		res, err := r.db.Exec(ctx, `DELETE FROM reply_events WHERE id = ?`, ev.ID)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
	}
}

// listenPostgres opens ONE dedicated pgx connection outside storedb.DB's pool
// so LISTEN/NOTIFY never occupies a pooled slot from maxOpenPostgres.
func (r *Relay) listenPostgres(ctx context.Context, out chan<- string) {
	parsed, err := storedb.ParseTarget(r.target, storedb.BackendPostgres)
	if err != nil {
		return
	}
	for ctx.Err() == nil {
		conn, err := pgx.Connect(ctx, parsed.Address)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if _, err := conn.Exec(ctx, "LISTEN "+pgNotifyChannel); err != nil {
			_ = conn.Close(context.Background())
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for ctx.Err() == nil {
			n, err := conn.WaitForNotification(ctx)
			if err != nil {
				break
			}
			select {
			case out <- n.Payload:
			default:
			}
		}
		_ = conn.Close(context.Background())
	}
}
