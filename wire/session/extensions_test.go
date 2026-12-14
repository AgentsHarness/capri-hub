package session

import "testing"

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
