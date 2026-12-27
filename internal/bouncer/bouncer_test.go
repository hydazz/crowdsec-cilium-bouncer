package bouncer

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
)

const (
	ip    = `{"id":101,"scope":"Ip","type":"ban","value":"192.0.2.142"}`
	host  = `{"id":102,"scope":"Range","type":"ban","value":"192.0.2.142/32"}`
	block = `{"id":103,"scope":"Range","type":"ban","value":"2001:db8:ab::/48"}`
	empty = `{"new":[],"deleted":[]}`
)

func TestOverlappingBans(t *testing.T) {
	api := new(groupAPI)
	b := &Bouncer{client: api, metrics: newMetrics()}
	now := time.Now()
	poll(t, b, now, true, `{"new":[`+ip+`,`+host+`,`+block+`],"deleted":[]}`, "", http.StatusOK)
	api.check(t, "192.0.2.142/32", "2001:db8:ab::/48")
	initial := api.writes

	poll(t, b, now, false, `{"new":[],"deleted":[`+ip+`]}`, "", http.StatusOK)
	poll(t, b, now, false, `{"new":[`+host+`],"deleted":[`+ip+`]}`, "", http.StatusOK)
	if api.writes != initial {
		t.Fatal("unchanged prefix set caused a write")
	}
	poll(t, b, now, false, `{"new":[],"deleted":[`+host+`]}`, "", http.StatusOK)
	api.check(t, "2001:db8:ab::/48")
	if api.writes != initial+1 {
		t.Fatal("removing one prefix should change exactly one group")
	}
}

func TestRecoveryAfterLostResponses(t *testing.T) {
	api := new(groupAPI)
	b := &Bouncer{client: api, metrics: newMetrics()}
	now := time.Now()
	both := `{"new":[` + ip + `,` + block + `],"deleted":[]}`
	api.loseResponse = true
	poll(t, b, now, true, both, "", http.StatusServiceUnavailable)
	poll(t, b, now, true, both, "", http.StatusOK)
	api.check(t, "192.0.2.142/32", "2001:db8:ab::/48")
	if api.writes != 2 {
		t.Fatalf("got %d writes, expected 2 including the committed write", api.writes)
	}

	// LAPI may have advanced its cursor before the response was interrupted.
	poll(t, b, now, false, `{"new":[],"deleted":[`+ip, "", http.StatusServiceUnavailable)
	api.check(t, "192.0.2.142/32", "2001:db8:ab::/48")
	poll(t, b, now, true, empty, "["+block+"]", http.StatusOK)
	api.check(t, "2001:db8:ab::/48")
}

func TestFullSyncConfirmsRemovalsAndRepairsDrift(t *testing.T) {
	api := new(groupAPI)
	b := &Bouncer{client: api, metrics: newMetrics()}
	now := time.Now()
	active := `{"new":[` + ip + `],"deleted":[]}`
	poll(t, b, now, true, active, "", http.StatusOK)
	clear(api.objects)
	poll(t, b, now.Add(time.Hour), true, active, "", http.StatusOK)
	api.check(t, "192.0.2.142/32")

	// A failed page can look like a complete but empty startup response.
	b = &Bouncer{client: api, metrics: newMetrics()}
	poll(t, b, now, true, empty, "unavailable", http.StatusServiceUnavailable)
	api.check(t, "192.0.2.142/32")
	poll(t, b, now, true, empty, "["+ip+"]", http.StatusOK)
	api.check(t, "192.0.2.142/32")
	// The non-stream endpoint returns null when the last ban expires.
	poll(t, b, now.Add(time.Hour), true, empty, "null", http.StatusOK)
	api.check(t)
}

func TestForeignGroupIsLeftAlone(t *testing.T) {
	obj := &unstructured.Unstructured{}
	obj.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "someone-else"})
	api := &groupAPI{objects: map[string]*unstructured.Unstructured{"crowdsec-09": obj}}
	b := &Bouncer{client: api, metrics: newMetrics()}
	poll(t, b, time.Now(), true, `{"new":[`+ip+`],"deleted":[]}`, "", http.StatusServiceUnavailable)
	if api.writes != 0 {
		t.Fatal("wrote to a group owned by another controller")
	}
}

func TestDecisionScopeAndAddressSafety(t *testing.T) {
	active := make(bans)
	err := active.add([]decision{
		{1, "ban", "Ip", "::ffff:192.0.2.1"},
		{2, "ban", "Ip", "2001:db8::8"},
		{3, "ban", "range", "203.0.113.7/24"},
		{4, "captcha", "Ip", "192.0.2.4"},
		{5, "ban", "username", "192.0.2.5"},
		{6, "ban", "Ip", "::ffff:10.0.0.1"},
		{7, "ban", "Range", "8.0.0.0/6"},
		{8, "ban", "Range", "::/0"},
		{9, "ban", "Ip", "fe80::1%eth0"},
		{10, "ban", "Ip", "127.0.0.1"},
		{11, "ban", "Range", "garbage"},
		{12, "ban", "Ip", "192.0.2.6/16"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, prefix := range active {
		got = append(got, prefix.String())
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"192.0.2.1/32", "2001:db8::8/128", "203.0.113.0/24"}) {
		t.Fatalf("unexpected bans: %v", got)
	}
}

func poll(t *testing.T, b *Bouncer, now time.Time, full bool, stream, snapshot string, status int) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.Header.Get("X-Api-Key") != "test-key" || q.Get("type") != "ban" || q.Get("scopes") != "ip,range" {
			t.Errorf("unexpected LAPI request: %s %s", r.Method, r.URL)
		}
		if got, want := r.UserAgent(), "crowdsec-cilium-bouncer/1.2.3"; got != want {
			t.Errorf("%s User-Agent = %q, want %q", r.URL.Path, got, want)
		}
		switch r.URL.Path {
		case "/v1/decisions/stream":
			if q.Get("startup") != strconv.FormatBool(full) || q.Get("dedup") != "false" {
				t.Errorf("unexpected stream options: %s", r.URL)
			}
			_, _ = io.WriteString(w, stream)
		case "/v1/decisions":
			if snapshot == "" {
				t.Error("unexpected full list request")
			}
			if snapshot == "unavailable" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, snapshot)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	b.api = newLAPI(server.URL+"/", "test-key", "1.2.3")
	b.poll(t.Context(), now, slog.New(slog.DiscardHandler))
	resp := httptest.NewRecorder()
	b.Handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if resp.Code != status {
		t.Fatalf("readiness = %d, want %d", resp.Code, status)
	}
}

type groupAPI struct {
	dynamic.ResourceInterface
	objects      map[string]*unstructured.Unstructured
	writes       int
	loseResponse bool
}

func (a *groupAPI) Get(_ context.Context, key string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	if obj := a.objects[key]; obj != nil {
		return obj.DeepCopy(), nil
	}
	return nil, apierrors.NewNotFound(resource.GroupResource(), key)
}

func (a *groupAPI) Apply(_ context.Context, key string, obj *unstructured.Unstructured, _ metav1.ApplyOptions, _ ...string) (*unstructured.Unstructured, error) {
	if a.objects == nil {
		a.objects = make(map[string]*unstructured.Unstructured)
	}
	a.writes++
	a.objects[key] = obj.DeepCopy()
	a.objects[key].SetResourceVersion(strconv.Itoa(a.writes))
	if a.loseResponse {
		a.loseResponse = false
		return nil, context.DeadlineExceeded
	}
	return a.objects[key], nil
}

func (a *groupAPI) check(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for key, obj := range a.objects {
		cidrs, ok, err := unstructured.NestedStringSlice(obj.Object, "spec", "externalCIDRs")
		if !ok || err != nil || obj.GetLabels()["app.kubernetes.io/managed-by"] != "crowdsec-cilium-bouncer" {
			t.Fatalf("unselectable group %s: %v", key, obj)
		}
		got = append(got, cidrs...)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("applied %v, want %v", got, want)
	}
}
