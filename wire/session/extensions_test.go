package session

import "testing"

func TestLegacyGrantsRequireTheirBoundProvider(t *testing.T) {
	caps := map[string]bool{GrokExtensions: true, GrokBilling: true, Billing: true, GrokMemory: true}
	info := RuntimeInfo{ID: "grok", Available: true, Capabilities: caps}
	for _, key := range []string{GrokExtensions, GrokMemory, Billing, GrokBilling} {
		if granted, handled := LegacyExtensionGrant(info, key, true); !handled || !granted {
			t.Fatalf("bound provider lost %s", key)
		}
		if granted, handled := LegacyExtensionGrant(info, key, false); !handled || granted {
			t.Fatalf("unbound provider acquired %s", key)
		}
		foreign := info
		foreign.ID = "example"
		if granted, handled := LegacyExtensionGrant(foreign, key, true); !handled || granted {
			t.Fatalf("foreign provider acquired %s", key)
		}
	}
	caps[GrokExtensions] = false
	if granted, _ := LegacyExtensionGrant(info, Billing, true); granted {
		t.Fatal("billing ignored the provider veto")
	}
	for _, key := range []string{HostGoal, HostGoalManage, "example.notes", Compact} {
		if _, handled := LegacyExtensionGrant(info, key, true); handled {
			t.Fatalf("legacy provider claimed %s", key)
		}
	}
}

func TestNativeExtensionDependencies(t *testing.T) {
	for _, pair := range [][2]string{{GrokAgentsManage, GrokAgents}, {HostGoalManage, HostGoal}, {GrokMcpCall, GrokMcp}, {GrokMcpAuth, GrokMcp}, {GrokBilling, Billing}, {GrokMode, Permissions}} {
		key, base := pair[0], pair[1]
		caps := map[string]bool{GrokExtensions: true}
		if NativeExtensionAllowed(caps, key) {
			t.Fatal("legacy group granted", key)
		}
		caps[key] = true
		if NativeExtensionAllowed(caps, key) {
			t.Fatal("missing dependency", key)
		}
		caps[base] = true
		delete(caps, GrokExtensions)
		if !NativeExtensionAllowed(caps, key) {
			t.Fatal("missing optional legacy declaration", key)
		}
		caps[GrokExtensions] = false
		if NativeExtensionAllowed(caps, key) {
			t.Fatal("explicit veto ignored", key)
		}
	}
}
