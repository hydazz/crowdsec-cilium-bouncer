package bouncer

import (
	"context"
	"fmt"
	"hash/crc32"
	"net/netip"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

const (
	name      = "crowdsec-cilium-bouncer"
	managedBy = "app.kubernetes.io/managed-by"
)

var resource = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumcidrgroups"}

type group struct {
	cidrs   []string
	version string
}

type groups [16]group

func groupName(i int) string { return fmt.Sprintf("crowdsec-%02d", i) }

// Stable buckets keep a single addition from shifting every subsequent group.
func (b bans) groups() groups {
	unique := make(map[netip.Prefix]struct{}, len(b))
	for _, p := range b {
		unique[p] = struct{}{}
	}
	var g groups
	for p := range unique {
		cidr := p.String()
		i := crc32.ChecksumIEEE([]byte(cidr)) % uint32(len(g))
		g[i].cidrs = append(g[i].cidrs, cidr)
	}
	for i := range g {
		slices.Sort(g[i].cidrs)
	}
	return g
}

func (g *groups) count() int {
	total := 0
	for _, bucket := range g {
		total += len(bucket.cidrs)
	}
	return total
}

func (g *groups) removesPrefixes(want groups) bool {
	for i, bucket := range g {
		for _, cidr := range bucket.cidrs {
			if _, ok := slices.BinarySearch(want[i].cidrs, cidr); !ok {
				return true
			}
		}
	}
	return false
}

func readGroups(ctx context.Context, client dynamic.ResourceInterface) (groups, error) {
	var g groups
	for i := range g {
		key := groupName(i)
		obj, err := client.Get(ctx, key, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return groups{}, fmt.Errorf("get %s: %w", key, err)
		}
		if obj.GetLabels()[managedBy] != name {
			return groups{}, fmt.Errorf("refusing to overwrite %s without %s=%s", key, managedBy, name)
		}
		cidrs, _, err := unstructured.NestedStringSlice(obj.Object, "spec", "externalCIDRs")
		if err != nil {
			return groups{}, fmt.Errorf("read %s: %w", key, err)
		}
		g[i] = group{cidrs: cidrs, version: obj.GetResourceVersion()}
	}
	return g, nil
}

func (g *groups) apply(ctx context.Context, client dynamic.ResourceInterface, want groups) (int, error) {
	writes := 0
	for i, desired := range want {
		if slices.Equal(g[i].cidrs, desired.cidrs) {
			continue
		}
		obj := &unstructured.Unstructured{}
		obj.SetAPIVersion("cilium.io/v2")
		obj.SetKind("CiliumCIDRGroup")
		obj.SetName(groupName(i))
		obj.SetLabels(map[string]string{managedBy: name})
		if err := unstructured.SetNestedStringSlice(obj.Object, desired.cidrs, "spec", "externalCIDRs"); err != nil {
			return writes, err
		}
		// Reclaim manually edited fields only on the exact version whose
		// ownership we checked. A concurrent edit requires a fresh read.
		obj.SetResourceVersion(g[i].version)
		saved, err := client.Apply(ctx, obj.GetName(), obj, metav1.ApplyOptions{
			FieldManager: name,
			Force:        g[i].version != "",
		})
		if err != nil {
			return writes, fmt.Errorf("apply %s: %w", obj.GetName(), err)
		}
		g[i] = group{cidrs: desired.cidrs, version: saved.GetResourceVersion()}
		writes++
	}
	return writes, nil
}
