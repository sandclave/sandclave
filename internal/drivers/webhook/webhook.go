// Package webhook is the HTTP channel driver: POST {"from","text"} in,
// reply out. Inbound events go to the router; the session's reply resolves
// the pending request by correlation id. It attaches to the shared
// httpd.Server (see internal/drivers/httpd) rather than listening on its own
// port.
//
// Reply modes (channel config):
//   - sync (default): the POST parks until the agent replies or `timeout`
//     (default 55s) elapses → 504. The reply body is plain text.
//   - async (`async: true`): the POST returns 202 + {"id": ...} immediately;
//     the reply is collected via GET <path>result/<id> (200 + text when done,
//     202 while pending) or POSTed to a caller-supplied `callback_url` in the
//     request body. Async jobs are never cut off by the sync timeout — that
//     is the point of the mode — and expire after jobRetention.
//
// Inbound media: an optional "attachments" array of {mime, name, data
// (base64)} objects is accepted when the channel media policy allows the
// mime; parts land in the blob store and ride the message as descriptors.
package webhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/storedb"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// defaultTimeout is the sync reply wait when the channel sets no timeout.
const defaultTimeout = 55 * time.Second

// jobRetention bounds how long a finished (or never-polled) async job is kept.
const jobRetention = 15 * time.Minute

// Options tunes a webhook driver (from the channel's YAML block).
type Options struct {
	Token           string
	Timeout         time.Duration // sync reply wait; <= 0 selects defaultTimeout
	Async           bool          // 202 + job id instead of parking the response
	DefaultUserUUID string        // core-owned tenant stamp (e.g. "cell:<cid>")
}

// Driver accepts webhooks and implements gateway.Driver for replies.
type Driver struct {
	name  string
	path  string
	agent string
	sink  router.Sink
	store media.Store // nil = media policy disabled
	pol   media.Policy
	opts  Options
	log   *slog.Logger
	http  *http.Client // callback delivery, guarded by the shared outbound policy

	mu          sync.Mutex
	pending     map[string]chan string // request id → reply waiter (sync)
	jobs        map[string]*job        // request id → async result slot
	originOwner string
	db          *storedb.DB
}

// job is one async request's result slot. The reply lands here whenever the
// agent produces it; a poll reads it (consuming the job) and a callback_url
// fires once on completion.
type job struct {
	done     bool
	text     string
	callback string
	expires  time.Time
}

func New(name, path, agent string, sink router.Sink, srv *httpd.Server, store media.Store, pol media.Policy, opts Options, netPol netguard.Policy, log *slog.Logger) *Driver {
	if path == "" {
		path = "/webhook/"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	d := &Driver{
		name:  name,
		path:  path,
		agent: agent,
		sink:  sink,
		store: store,
		pol:   pol,
		opts:  opts,
		log:   log.With("driver", "webhook", "channel", name),
		// The callback client carries the same address guard the loop's
		// http.request and builtin:fetch use. callback_url is caller-supplied
		// and only scheme-checked, so without this any caller reaching the
		// channel could have the runtime POST an agent's reply to an internal
		// address — a service on the private network, or a cloud metadata
		// endpoint on link-local. Sharing one Policy also means
		// net.http.allow_private still permits a legitimate local receiver.
		http:    &http.Client{Timeout: 10 * time.Second, Transport: netPol.Transport()},
		pending: map[string]chan string{},
		jobs:    map[string]*job{},
	}
	if srv != nil {
		srv.Handle(path, d.handle)
	}
	return d
}

// ServeHTTP dispatches webhook requests when mounted dynamically.
func (d *Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.handle(w, r)
}

func (d *Driver) Name() string { return d.name }

// SetOriginOwner stamps inbound requests with this instance's owner id for cross-AZ reply relay.
func (d *Driver) SetOriginOwner(owner string) {
	d.mu.Lock()
	d.originOwner = owner
	d.mu.Unlock()
}

// HasWaiter implements gateway.WaiterChecker for sync & local-async waiters.
func (d *Driver) HasWaiter(replyTo string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.pending[replyTo]; ok {
		return true
	}
	if _, ok := d.jobs[replyTo]; ok {
		return true
	}
	return false
}

// SetStore enables persistent webhook_jobs storage in storedb for cross-instance async polling.
func (d *Driver) SetStore(target string) error {
	db, err := storedb.Open(target)
	if err != nil {
		return fmt.Errorf("webhook store: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.ExecDDL(ctx, `
		CREATE TABLE IF NOT EXISTS webhook_jobs (
			id         TEXT PRIMARY KEY,
			channel    TEXT NOT NULL,
			done       INTEGER NOT NULL DEFAULT 0,
			text       TEXT NOT NULL DEFAULT '',
			callback   TEXT NOT NULL DEFAULT '',
			expires_at BIGINT NOT NULL
		)`); err != nil {
		_ = db.Close()
		return fmt.Errorf("webhook schema: %w", err)
	}
	_ = db.ExecDDL(ctx, `CREATE INDEX IF NOT EXISTS idx_webhook_jobs_expires ON webhook_jobs (expires_at)`)
	d.mu.Lock()
	if d.db != nil {
		_ = d.db.Close()
	}
	d.db = db
	d.mu.Unlock()
	return nil
}

// Close releases the underlying storedb reference if SetStore was called.
func (d *Driver) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	db := d.db
	d.db = nil
	d.mu.Unlock()
	if db == nil {
		return nil
	}
	return db.Close()
}

type inbound struct {
	From        string          `json:"from"`
	Text        string          `json:"text"`
	Attachments []inboundAttach `json:"attachments"`
	CallbackURL string          `json:"callback_url"` // async mode: POST the reply here
}

type inboundAttach struct {
	MIME string `json:"mime"`
	Name string `json:"name"`
	Data string `json:"data"` // base64; the only supported webhook source
}

// maxRequestBytes bounds the whole POST body (text + inline base64 media).
const maxRequestBytes = 24 << 20 // 24 MiB

func (d *Driver) handle(w http.ResponseWriter, r *http.Request) {
	if d.opts.Token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.opts.Token)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	// Async result polling lives under the same mounted path.
	if r.Method == http.MethodGet {
		if id, ok := strings.CutPrefix(strings.TrimPrefix(r.URL.Path, d.path), "result/"); ok && id != "" {
			d.handleResult(w, id)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var in inbound
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRequestBytes)).Decode(&in); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	d.log.Debug("webhook received", "from", in.From, "text_len", len(in.Text), "attachments", len(in.Attachments))

	id := "wh-" + uuid.NewString()

	if d.opts.Async {
		if in.CallbackURL != "" && !validCallback(in.CallbackURL) {
			http.Error(w, "callback_url must be http(s)", http.StatusBadRequest)
			return
		}
		exp := time.Now().Add(jobRetention)
		d.mu.Lock()
		d.sweepLocked()
		if d.db != nil {
			db := d.db
			d.mu.Unlock()
			_, _ = db.Exec(context.Background(), `
				INSERT INTO webhook_jobs (id, channel, done, text, callback, expires_at)
				VALUES (?, ?, 0, '', ?, ?)`, id, d.name, in.CallbackURL, exp.UnixMilli())
			_, _ = db.Exec(context.Background(), `DELETE FROM webhook_jobs WHERE expires_at < ?`, time.Now().UnixMilli())
		} else {
			d.jobs[id] = &job{callback: in.CallbackURL, expires: exp}
			d.mu.Unlock()
		}
		d.submit(id, in, nil)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"id":%q,"status":"pending"}`, id)
		return
	}

	replyCh := make(chan string, 1)
	failCh := make(chan error, 1)
	d.mu.Lock()
	d.pending[id] = replyCh
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.pending, id)
		d.mu.Unlock()
	}()

	d.submit(id, in, func(err error) {
		select {
		case failCh <- err:
		default:
		}
	})

	select {
	case reply := <-replyCh:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, reply)
	case err := <-failCh:
		switch {
		case errors.Is(err, router.ErrQueueFull), errors.Is(err, router.ErrNotRouted):
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
		case errors.Is(err, supervisor.ErrTenantBusy), errors.Is(err, supervisor.ErrSessionCap):
			http.Error(w, err.Error(), http.StatusTooManyRequests)
		default:
			http.Error(w, "routing failed", http.StatusBadGateway)
		}
	case <-time.After(d.opts.Timeout):
		http.Error(w, "agent timeout", http.StatusGatewayTimeout)
	case <-r.Context().Done():
	}
}

// submit forwards the inbound event to the router with the correlation id.
func (d *Driver) submit(id string, in inbound, fail func(error)) {
	d.mu.Lock()
	origin := d.originOwner
	d.mu.Unlock()
	from := "user:webhook:" + d.name + ":anonymous"
	if d.opts.Token != "" {
		sum := sha256.Sum256([]byte(d.opts.Token))
		from = "user:webhook:" + d.name + ":token:" + hex.EncodeToString(sum[:8])
	}
	userUUID := ""
	if d.opts.DefaultUserUUID != "" {
		userUUID = d.opts.DefaultUserUUID
	}
	d.sink.Submit(router.Inbound{
		Channel: d.name,
		Agent:   d.agent,
		Message: session.Message{
			ID:          id,
			Type:        "user",
			From:        from,
			Provenance:  &session.Provenance{Kind: "channel", Principal: from, UserUUID: &userUUID},
			Payload:     map[string]any{"claimed_from": in.From},
			Text:        in.Text,
			Channel:     d.name,
			ReplyTo:     id,
			OriginOwner: origin,
			Attachments: d.ingestAttachments(in.Attachments),
			Ts:          time.Now().Unix(),
		},
		Fail: fail,
	})
}

// handleResult serves GET <path>result/<id>: 200 + the reply when the job is
// done (consuming it), 202 while pending, 404 for an unknown id.
func (d *Driver) handleResult(w http.ResponseWriter, id string) {
	d.mu.Lock()
	if d.db != nil {
		db := d.db
		d.mu.Unlock()
		var doneInt int
		var text string
		var expMS int64
		err := db.QueryRow(context.Background(), `SELECT done, text, expires_at FROM webhook_jobs WHERE id = ? AND channel = ?`, id, d.name).Scan(&doneInt, &text, &expMS)
		if err == sql.ErrNoRows || time.Now().UnixMilli() > expMS {
			http.Error(w, "unknown job", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "job lookup failed", http.StatusInternalServerError)
			return
		}
		if doneInt == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"id":%q,"status":"pending"}`, id)
			return
		}
		_, _ = db.Exec(context.Background(), `DELETE FROM webhook_jobs WHERE id = ? AND channel = ?`, id, d.name)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, text)
		return
	}
	j, ok := d.jobs[id]
	if ok && j.done {
		delete(d.jobs, id)
	}
	d.mu.Unlock()
	if !ok {
		http.Error(w, "unknown job", http.StatusNotFound)
		return
	}
	if !j.done {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"id":%q,"status":"pending"}`, id)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprint(w, j.text)
}

// validCallback restricts callback URLs to plain http(s) so a webhook caller
// cannot turn the runtime into a file:/gopher: client.
func validCallback(u string) bool {
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}

// sweepLocked drops expired async jobs. Caller holds d.mu.
func (d *Driver) sweepLocked() {
	now := time.Now()
	for id, j := range d.jobs {
		if now.After(j.expires) {
			delete(d.jobs, id)
		}
	}
}

// ingestAttachments stores inline base64 attachments per the channel media
// policy. Parts that fail the policy or decode are skipped with a log line —
// the text still flows (honest degradation at the channel boundary).
func (d *Driver) ingestAttachments(in []inboundAttach) []media.Part {
	if len(in) == 0 || d.store == nil || !d.pol.Enabled() {
		return nil
	}
	var out []media.Part
	for _, a := range in {
		mime := a.MIME
		if mime == "" {
			mime = "application/octet-stream"
		}
		if !d.pol.Allows(mime) {
			d.log.Warn("webhook attachment dropped: mime not allowed", "mime", mime)
			metrics.Inc("sandclave_media_unsupported")
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(a.Data)
		if err != nil {
			d.log.Warn("webhook attachment dropped: bad base64", "name", a.Name)
			metrics.Inc("sandclave_media_unsupported")
			continue
		}
		ref, err := d.store.Put(bytes.NewReader(raw), mime, d.pol)
		if err != nil {
			d.log.Warn("webhook attachment store failed", "err", err)
			continue
		}
		metrics.Add("sandclave_media_bytes", ref.Size)
		out = append(out, media.Part{Type: media.Classify(mime), MIME: mime, Handle: ref.Handle, Name: a.Name})
	}
	if len(out) > 0 {
		metrics.Inc("sandclave_media_ingested")
	}
	return out
}

// Deliver implements gateway.Driver: resolves the reply for the pending
// request this message belongs to. Media replies are not supported on this
// channel (the response body is text) — they fail loudly, never silently.
func (d *Driver) Deliver(replyToID string, text string, attachments []media.Part) error {
	if len(attachments) > 0 {
		return fmt.Errorf("webhook channel %q does not support media replies", d.name)
	}
	d.mu.Lock()
	if ch, ok := d.pending[replyToID]; ok {
		delete(d.pending, replyToID)
		d.mu.Unlock()
		select {
		case ch <- text:
		default:
		}
		return nil
	}
	if j, ok := d.jobs[replyToID]; ok {
		j.done = true
		j.text = text
		j.expires = time.Now().Add(jobRetention)
		callback := j.callback
		d.mu.Unlock()
		if callback != "" {
			go d.postCallback(callback, text)
		}
		return nil
	}
	db := d.db
	d.mu.Unlock()
	if db != nil {
		var callback string
		err := db.QueryRow(context.Background(), `SELECT callback FROM webhook_jobs WHERE id = ? AND channel = ?`, replyToID, d.name).Scan(&callback)
		if err == nil {
			expMS := time.Now().Add(jobRetention).UnixMilli()
			res, uerr := db.Exec(context.Background(), `UPDATE webhook_jobs SET done = 1, text = ?, expires_at = ? WHERE id = ? AND channel = ?`, text, expMS, replyToID, d.name)
			if uerr == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					if callback != "" {
						go d.postCallback(callback, text)
					}
					return nil
				}
			}
		}
	}
	return fmt.Errorf("no pending request %q", replyToID)
}

// postCallback delivers an async reply to the caller-supplied URL. Failures
// are logged, never fatal — the result stays pollable until expiry.
func (d *Driver) postCallback(url, text string) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(text))
	if err != nil {
		d.log.Warn("webhook callback build failed", "err", err)
		return
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := d.http.Do(req)
	if err != nil {
		d.log.Warn("webhook callback failed", "url", url, "err", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		d.log.Warn("webhook callback rejected", "url", url, "status", resp.StatusCode)
	}
}
