package applier_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/runos-official/rolekeeper/bundle"
	"github.com/runos-official/rolekeeper/kobj"
	"github.com/runos-official/rolekeeper/reconcile"
)

// brokenKube fails every write while err is set.
type brokenKube struct {
	reconcile.Kube
	err error
}

func (k *brokenKube) Create(ctx context.Context, o kobj.Object) error {
	if k.err != nil {
		return k.err
	}
	return k.Kube.Create(ctx, o)
}

// lastApplied is what a reader of status.json sees under last_applied.
type lastApplied struct {
	Version        uint64    `json:"version"`
	Digest         string    `json:"digest"`
	EnvelopeSHA256 string    `json:"envelope_sha256"`
	Namespaces     []string  `json:"namespaces"`
	AppliedAt      time.Time `json:"applied_at"`
}

func (r *relayRig) lastApplied(t *testing.T) *lastApplied {
	t.Helper()
	cm, ok, _ := r.rk.Get(context.Background(), kobj.KindConfigMap, relayNS, "roid-rbac-status")
	if !ok {
		t.Fatal("the applier wrote no status ConfigMap")
	}
	var st struct {
		LastApplied *lastApplied `json:"last_applied"`
	}
	if err := json.Unmarshal([]byte(cm.Data["status.json"]), &st); err != nil {
		t.Fatal(err)
	}
	return st.LastApplied
}

// wantApplied checks that the status names the bundle of raw and ns as the last
// ones applied.
func (r *relayRig) wantApplied(t *testing.T, version uint64, raw []byte, ns ...string) {
	t.Helper()
	got := r.lastApplied(t)
	if got == nil {
		t.Fatal("the status names no applied bundle")
	}
	if got.Version != version || got.EnvelopeSHA256 != sha(raw) || got.Digest == "" || got.AppliedAt.IsZero() ||
		!reflect.DeepEqual(got.Namespaces, ns) {
		t.Errorf("last_applied = %+v, want v%d of envelope %s for %v", *got, version, sha(raw), ns)
	}
}

// A reader of the status alone can tell which bundle and which namespaces the
// last applied pass covered, whatever the passes after it do.
func TestRelayStatusNamesWhatTheLastAppliedPassCovered(t *testing.T) {
	r := newRelayRig(t)
	r.labelled = []string{"web", "apps"}
	a := r.mk(t)
	kube := &brokenKube{Kube: a.Kube}
	a.Kube = kube
	// Before the first bundle.
	if _, err := a.RunOnce(context.Background()); err == nil {
		t.Fatal("a pass with no bundle reports no error")
	}
	if got := r.lastApplied(t); got != nil {
		t.Fatalf("last_applied = %+v before any bundle applied", *got)
	}
	first := r.publish(t, 1, "alice")
	mustPass(t, a)
	r.wantApplied(t, 1, first, "apps", "web")

	// The cluster labels one more namespace. The proposal moves at once. What was
	// applied does not: the bundle does not cover the new namespace.
	r.now = r.now.Add(time.Minute)
	r.labelled = append(r.labelled, "extra")
	if res, err := a.RunOnce(context.Background()); err != nil || !res.Lagging {
		t.Fatalf("lagging pass: %+v %v", res, err)
	}
	if st := r.status(t); len(st.Namespaces) != 3 {
		t.Fatalf("the proposal holds %v", st.Namespaces)
	}
	r.wantApplied(t, 1, first, "apps", "web")

	// The next bundle covers it, but its pass fails.
	r.now = r.now.Add(time.Minute)
	kube.err = errTest
	second := r.publish(t, 2, "alice", "bob")
	if _, err := a.RunOnce(context.Background()); err == nil {
		t.Fatal("a pass with failing writes reports no error")
	}
	if st := r.status(t); st.SeenEnvelopeSHA256 != sha(second) {
		t.Fatal("the status does not name the new envelope as seen")
	}
	r.wantApplied(t, 1, first, "apps", "web")

	// The fetch fails.
	r.rk.failGet["roid-rbac-bundle"] = errTest
	r.now = r.now.Add(2 * time.Minute)
	if _, err := a.RunOnce(context.Background()); err == nil {
		t.Fatal("a pass that cannot read its bundle reports no error")
	}
	r.wantApplied(t, 1, first, "apps", "web")

	// All is well again: the same bundle applies, with no new delivery.
	delete(r.rk.failGet, "roid-rbac-bundle")
	kube.err = nil
	r.now = r.now.Add(time.Minute)
	mustPass(t, a)
	r.wantApplied(t, 2, second, "apps", "extra", "web")

	// A deny-only bundle changes no binding, so the full bundle before it stays.
	r.now = r.now.Add(time.Minute)
	r.write(t, r.envelope(t, bundle.Bundle{Version: 3, Namespaces: r.labelled, DenyOnly: true, Objects: denyObjs(t, r.now)}), "")
	mustPass(t, a)
	r.wantApplied(t, 2, second, "apps", "extra", "web")

	// A retire bundle removes every binding: nothing is applied any more.
	r.now = r.now.Add(time.Minute)
	r.write(t, r.envelope(t, bundle.Bundle{Version: 4, Namespaces: r.labelled, Retire: true, Objects: denyObjs(t, r.now)}), "")
	mustPass(t, a)
	if got := r.lastApplied(t); got != nil {
		t.Errorf("last_applied = %+v after a retire bundle", *got)
	}
}

// brokenFloor cannot store.
type brokenFloor struct{ bundle.FloorStore }

func (brokenFloor) Store(context.Context, bundle.Floor) error { return errTest }

// The bindings are gone as soon as the retire bundle applied, also when its mark
// cannot be stored.
func TestRelayARetireWithoutADurableFloorNamesNoLastAppliedBundle(t *testing.T) {
	r := newRelayRig(t)
	a := r.mk(t)
	raw := r.publish(t, 1, "alice")
	mustPass(t, a)
	r.wantApplied(t, 1, raw, "apps")

	a.Floor = brokenFloor{a.Floor}
	r.now = r.now.Add(time.Minute)
	r.write(t, r.envelope(t, bundle.Bundle{Version: 2, Namespaces: r.labelled, Retire: true, Objects: denyObjs(t, r.now)}), "")
	if _, err := a.RunOnce(context.Background()); err == nil {
		t.Fatal("a retire mark that is not stored reports no error")
	}
	if !r.status(t).Status.Retired {
		t.Fatal("the status does not say that the applier retired")
	}
	if got := r.lastApplied(t); got != nil {
		t.Errorf("last_applied = %+v after a retire bundle", *got)
	}
}

// A new process does not know what the one before it applied. It says so until
// its own first pass, instead of a guess.
func TestRelayANewProcessNamesNoAppliedBundleBeforeItsFirstPass(t *testing.T) {
	r := newRelayRig(t)
	raw := r.publish(t, 1, "alice")
	mustPass(t, r.mk(t))
	r.wantApplied(t, 1, raw, "apps")

	r.now = r.now.Add(time.Minute)
	b := r.mk(t)
	r.rk.failGet["roid-rbac-bundle"] = errTest
	if _, err := b.RunOnce(context.Background()); !errors.Is(err, errTest) {
		t.Fatalf("err = %v", err)
	}
	if got := r.lastApplied(t); got != nil {
		t.Errorf("last_applied = %+v before the first pass of the new process", *got)
	}
	delete(r.rk.failGet, "roid-rbac-bundle")
	mustPass(t, b)
	r.wantApplied(t, 1, raw, "apps")
}

// The status has a size limit. The entry about the last applied bundle is the
// first thing to go: the proposal stays as before, and a list that is cut short
// would read as "covers no namespace".
func TestRelayAStatusNearItsLimitKeepsTheProposal(t *testing.T) {
	r := newRelayRig(t)
	r.labelled = nil
	for i := 0; i < 1200; i++ {
		r.labelled = append(r.labelled, fmt.Sprintf("team-with-a-rather-long-namespace-name-%04d", i))
	}
	a := r.mk(t)
	r.publish(t, 1)
	mustPass(t, a)
	st := r.status(t)
	if !st.Status.Applied || len(st.Namespaces) != len(r.labelled) {
		t.Fatalf("applied %v with %d of %d namespaces", st.Status.Applied, len(st.Namespaces), len(r.labelled))
	}
	if got := r.lastApplied(t); got != nil {
		t.Errorf("last_applied names %d namespaces for v%d in a status that has no room for them", len(got.Namespaces), got.Version)
	}
	// With room for both, both are there.
	r.labelled = r.labelled[:300]
	r.now = r.now.Add(time.Minute)
	raw := r.publish(t, 2)
	mustPass(t, a)
	r.wantApplied(t, 2, raw, r.labelled...)
}
