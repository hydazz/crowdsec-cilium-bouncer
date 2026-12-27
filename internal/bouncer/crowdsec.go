package bouncer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type lapi struct {
	url, key  string
	userAgent string
	client    *http.Client
}

func newLAPI(url, key, version string) *lapi {
	return &lapi{
		url:       strings.TrimRight(url, "/") + "/v1/decisions",
		key:       key,
		userAgent: name + "/" + version,
		client: &http.Client{
			Timeout: 30 * time.Second,
			// X-Api-Key must stay on the configured LAPI.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type decision struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Scope string `json:"scope"`
	Value string `json:"value"`
}

type changes struct {
	New     []decision `json:"new"`
	Deleted []decision `json:"deleted"`
}

func (l *lapi) get(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.url+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", l.key)
	req.Header.Set("User-Agent", l.userAgent)
	resp, err := l.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("LAPI returned %s", resp.Status)
	}
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode decisions: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after decisions")
	}
	return nil
}

const filters = "?scopes=ip,range&type=ban"

func (l *lapi) stream(ctx context.Context, full bool) (changes, error) {
	var diff changes
	// Track individual decisions so removing a ban cannot lift another ban
	// on the same prefix (including an Ip and an equivalent /32 Range).
	path := "/stream" + filters + "&dedup=false&startup=" + strconv.FormatBool(full)
	if err := l.get(ctx, path, &diff); err != nil {
		return changes{}, err
	}
	if diff.New == nil || diff.Deleted == nil {
		return changes{}, errors.New("missing new or deleted decision array")
	}
	return diff, nil
}

type bans map[int64]netip.Prefix

func (b bans) add(decisions []decision) error {
	for _, d := range decisions {
		if d.Type != "ban" {
			continue
		}
		if d.ID <= 0 {
			return errors.New("ban without a decision ID")
		}
		if p, ok := d.prefix(); ok {
			b[d.ID] = p
		}
	}
	return nil
}

// Reject ranges overlapping local space, even if the first address is public.
var local = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func (d decision) prefix() (netip.Prefix, bool) {
	var p netip.Prefix
	switch strings.ToLower(d.Scope) {
	case "ip":
		ip, err := netip.ParseAddr(d.Value)
		if err != nil || ip.Zone() != "" {
			return netip.Prefix{}, false
		}
		ip = ip.Unmap()
		p = netip.PrefixFrom(ip, ip.BitLen())
	case "range":
		prefix, err := netip.ParsePrefix(d.Value)
		if err != nil {
			return netip.Prefix{}, false
		}
		p = prefix.Masked()
	default:
		return netip.Prefix{}, false
	}
	return p, !slices.ContainsFunc(local, p.Overlaps)
}
