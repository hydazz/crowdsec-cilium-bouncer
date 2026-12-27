// Package bouncer keeps Cilium CIDR groups in sync with CrowdSec bans.
package bouncer

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"k8s.io/client-go/dynamic"
)

// Bouncer has a single writer. Each instance needs its own LAPI key because
// CrowdSec advances the stream cursor when it serves a response.
type Bouncer struct {
	api      *lapi
	client   dynamic.ResourceInterface
	active   bans
	applied  groups
	nextFull time.Time
	metrics  *metrics
}

// New targets the cluster's crowdsec-00 through crowdsec-15 groups.
func New(url, key, version string, kube dynamic.Interface) *Bouncer {
	return &Bouncer{api: newLAPI(url, key, version), client: kube.Resource(resource), metrics: newMetrics()}
}

// Run polls immediately and then at the configured interval until cancellation.
func (b *Bouncer) Run(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			b.poll(ctx, now, logger)
			timer.Reset(interval)
		}
	}
}

func (b *Bouncer) poll(ctx context.Context, now time.Time, logger *slog.Logger) {
	full := !now.Before(b.nextFull)
	writes, err := b.sync(ctx, full)
	if ctx.Err() != nil {
		return
	}
	count := b.applied.count()
	b.metrics.record(count, writes, err)
	if err != nil {
		// Either server may have committed its change before a timeout.
		b.nextFull = time.Time{}
		logger.ErrorContext(ctx, "sync failed", "error", err)
		return
	}
	if full {
		b.nextFull = now.Add(time.Hour)
	}
	if full || writes > 0 {
		logger.InfoContext(ctx, "synced bans", "full", full, "prefixes", count, "groups_updated", writes)
	} else {
		logger.DebugContext(ctx, "no changes")
	}
}

func (b *Bouncer) sync(ctx context.Context, full bool) (int, error) {
	diff, err := b.api.stream(ctx, full)
	if err != nil {
		return 0, fmt.Errorf("poll decisions: %w", err)
	}
	if full {
		b.applied, err = readGroups(ctx, b.client)
		if err != nil {
			return 0, err
		}
		b.active = make(bans, len(diff.New))
	} else {
		if len(diff.New) == 0 && len(diff.Deleted) == 0 {
			return 0, nil
		}
		for _, d := range diff.Deleted {
			delete(b.active, d.ID)
		}
	}
	if err := b.active.add(diff.New); err != nil {
		return 0, err
	}
	want := b.active.groups()
	if full && b.applied.removesPrefixes(want) {
		// LAPI 1.8.2 can close a failed stream page with valid JSON and
		// status 200. The non-stream endpoint queries before sending headers.
		var snapshot []decision
		if err := b.api.get(ctx, filters, &snapshot); err != nil {
			return 0, fmt.Errorf("confirm removals: %w", err)
		}
		b.active = make(bans, len(snapshot))
		if err := b.active.add(snapshot); err != nil {
			return 0, err
		}
		want = b.active.groups()
	}
	return b.applied.apply(ctx, b.client, want)
}
