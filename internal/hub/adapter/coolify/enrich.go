package coolify

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"warden/internal/core"
)

// Attributes added to a deployment change. Both are untrusted.
const (
	AttrDeploymentUUID = "deployment_uuid"
	AttrCommit         = "commit"
	AttrCommitMessage  = "commit_message"
)

// DeploymentReader looks a deployment up; *Client implements it.
type DeploymentReader interface {
	Deployment(ctx context.Context, uuid string) (Deployment, error)
}

// ChangeCompleter adds attributes to the stored change of a deployment.
type ChangeCompleter interface {
	CompleteDeployment(ctx context.Context, deploymentUUID string, attributes map[string]string) error
}

// EnricherOptions configures an Enricher. Zero fields take the defaults.
type EnricherOptions struct {
	Reader    DeploymentReader
	Completer ChangeCompleter
	Queue     int           // 64 waiting deployments; more are dropped
	Workers   int           // 2
	Timeout   time.Duration // 10 seconds per call
	Attempts  int           // 3
	Backoff   time.Duration // 5 seconds, doubled after each attempt
	After     func(time.Duration) <-chan time.Time
	Logger    *slog.Logger
}

// Enricher fetches the commit of a deployment after its change has been stored.
// It is best effort: what it cannot fetch stays absent.
type Enricher struct {
	o     EnricherOptions
	queue chan string
}

// NewEnricher checks the options.
func NewEnricher(o EnricherOptions) (*Enricher, error) {
	if o.Reader == nil || o.Completer == nil {
		return nil, errors.New("coolify: a reader and a completer are required")
	}
	if o.Queue <= 0 {
		o.Queue = 64
	}
	if o.Workers <= 0 {
		o.Workers = 2
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Attempts <= 0 {
		o.Attempts = 3
	}
	if o.Backoff <= 0 {
		o.Backoff = 5 * time.Second
	}
	if o.After == nil {
		o.After = time.After
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Enricher{o: o, queue: make(chan string, o.Queue)}, nil
}

// Enqueue takes a change the sink has stored. It never blocks, and ignores
// changes that are not deployments.
func (e *Enricher) Enqueue(c Change) {
	uuid := c.Attributes[AttrDeploymentUUID]
	if c.Kind != core.EventDeploy || !uuidPattern.MatchString(uuid) {
		return
	}
	select {
	case e.queue <- uuid:
	default:
		e.o.Logger.Warn("deployment not enriched", "reason", "queue full")
	}
}

// Run enriches until ctx ends.
func (e *Enricher) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range e.o.Workers {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case uuid := <-e.queue:
					e.enrich(ctx, uuid)
				}
			}
		})
	}
	wg.Wait()
}

// commitPattern excludes placeholders such as "HEAD".
var commitPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

func (e *Enricher) enrich(ctx context.Context, uuid string) {
	wait := e.o.Backoff
	var err error
	for i := range e.o.Attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return
			case <-e.o.After(wait):
			}
			wait *= 2
		}
		if err = e.try(ctx, uuid); err == nil {
			return
		}
	}
	if ctx.Err() == nil {
		e.o.Logger.Warn("deployment not enriched", "error", err)
	}
}

func (e *Enricher) try(ctx context.Context, uuid string) error {
	ctx, cancel := context.WithTimeout(ctx, e.o.Timeout)
	defer cancel()
	d, err := e.o.Reader.Deployment(ctx, uuid)
	if err != nil {
		return err
	}
	attrs := map[string]string{}
	if commitPattern.MatchString(d.Commit) {
		attrs[AttrCommit] = d.Commit
	}
	if m := bound(d.CommitMessage); m != "" {
		attrs[AttrCommitMessage] = m
	}
	if len(attrs) == 0 {
		return nil
	}
	return e.o.Completer.CompleteDeployment(ctx, uuid, attrs)
}
