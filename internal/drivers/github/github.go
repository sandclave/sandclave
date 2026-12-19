// Package github is a GitHub webhook intake driver. Unlike the chat webhook
// (which waits for a reply), a GitHub webhook expects a fast 200 and carries a
// signed JSON event, not a chat message. This driver verifies the
// X-Hub-Signature-256 HMAC, acknowledges immediately, and submits the event to
// the router as an agent-typed message whose payload is the decoded event. The
// route then delivers it to the owning project-manager session by repo slug.
//
// It attaches to the shared httpd.Server; the intake half only — there is
// nothing to reply to, so Deliver reports an error (events never carry a chat
// target).
package github

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// Driver receives GitHub webhooks and forwards them as agent events.
type Driver struct {
	name            string
	path            string
	agent           string
	secret          string // webhook secret for HMAC verification; required — an empty one verifies nothing
	defaultUserUUID string
	sink            router.Sink
	log             *slog.Logger
}

// New builds the driver and attaches its handler to the shared httpd.Server.
// secret is the GitHub webhook secret and is required: config.validate refuses
// a github channel without one, and an unresolvable ${VAR}/cred: reference skips
// the channel at construction rather than running it unauthenticated.
func New(name, path, agent, secret string, sink router.Sink, srv *httpd.Server, log *slog.Logger) *Driver {
	if path == "" {
		path = "/hooks/github/"
	}
	d := &Driver{
		name:   name,
		path:   path,
		agent:  agent,
		secret: secret,
		sink:   sink,
		log:    log.With("driver", "github", "channel", name),
	}
	if srv != nil {
		srv.Handle(path, d.handle)
	}
	return d
}

// ServeHTTP dispatches GitHub webhook requests when mounted dynamically.
func (d *Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.handle(w, r)
}

// SetDefaultUserUUID stamps a core-owned tenant UUID (e.g. "cell:<cid>") onto
// every inbound message delivered by this driver.
func (d *Driver) SetDefaultUserUUID(u string) {
	if d != nil {
		d.defaultUserUUID = u
	}
}

func (d *Driver) Name() string { return d.name }

// Deliver implements gateway.Driver. Events have no chat target, so there is
// nothing to deliver; this is always an error.
func (d *Driver) Deliver(replyTo string, text string, attachments []media.Part) error {
	return fmt.Errorf("github channel %q does not support replies", d.name)
}

// verifySignature checks the X-Hub-Signature-256 header against the body.
//
// An empty secret fails closed. It used to return true, so a channel built
// without a secret — or one whose ${VAR}/cred: reference did not resolve —
// accepted an unsigned event from anyone who found the path and handed it to
// the router as an agent turn. config.validate now requires the secret, so this
// is the belt for a driver constructed by hand.
func (d *Driver) verifySignature(body []byte, sigHeader string) bool {
	if d.secret == "" {
		return false
	}
	const prefix = "sha256="
	if len(sigHeader) <= len(prefix) || sigHeader[:len(prefix)] != prefix {
		return false
	}
	got, err := hex.DecodeString(sigHeader[len(prefix):])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(d.secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

func (d *Driver) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	if !d.verifySignature(body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}

	event := r.Header.Get("X-GitHub-Event")
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	d.log.Debug("github webhook event received", "event", event, "delivery", r.Header.Get("X-GitHub-Delivery"))

	// Acknowledge immediately; the event is processed asynchronously downstream.
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok")

	var prov *session.Provenance
	if d.defaultUserUUID != "" {
		u := d.defaultUserUUID
		prov = &session.Provenance{Kind: "channel", Principal: "channel:" + d.name, UserUUID: &u}
	}
	d.sink.Submit(router.Inbound{
		Channel: d.name,
		Agent:   d.agent,
		Message: session.Message{
			ID:         fmt.Sprintf("gh-%d", time.Now().UnixNano()),
			Type:       "agent",
			From:       "github",
			Provenance: prov,
			Channel:    d.name,
			Ts:         time.Now().Unix(),
			Payload: map[string]any{
				"type":   "project_event",
				"source": "github",
				"event":  event,
				"data":   payload,
			},
		},
	})
}

// Stop is a no-op now; the shared httpd.Server owns the listener lifetime. Kept
// as a method so callers that haven't been fully migrated don't break the build.
func (d *Driver) Stop(_ context.Context) {}
