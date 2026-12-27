package session

import "testing"

func TestNativeExtensionDependencies(t *testing.T) {
	for _, pair := range [][2]string{
		{CatalogMcpManage, CatalogMcp},
		{CatalogMcpToggleTool, CatalogMcpManage},
		{CatalogAgentsManage, CatalogAgents},
		{CatalogPluginsToggle, CatalogPluginsManage},
		{CatalogPluginsCheck, CatalogPluginsManage},
		{CatalogPluginsUpdate, CatalogPluginsManage},
		{CatalogSkillsManage, CatalogSkills},
		{CatalogHooksManage, CatalogHooks},
		{HostGoalManage, HostGoal},
		{GrokMemoryManage, GrokMemory},
		{GrokMode, Permissions},
	} {
		key, base := pair[0], pair[1]
		caps := map[string]bool{}
		if NativeExtensionAllowed(caps, key) {
			t.Fatal("missing grant enabled", key)
		}
		caps[key] = true
		if NativeExtensionAllowed(caps, key) {
			t.Fatal("missing dependency", key)
		}
		caps[base] = true
		if !NativeExtensionAllowed(caps, key) {
			t.Fatal("valid grant denied", key)
		}
		caps[key] = false
		if NativeExtensionAllowed(caps, key) {
			t.Fatal("explicit denial ignored", key)
		}
	}
}
