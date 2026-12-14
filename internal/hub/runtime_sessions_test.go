package hub

import (
	"strings"
	"testing"
)

func TestRuntimeSessionGuestIsolation(test *testing.T) {
	dir := test.TempDir()
	shared := "pi_" + strings.Repeat("a", 32)
	guest, err := NewWithDir(dir).CreateGuestToken("Pi", 0, []GuestSession{{HostID: "home", SessionID: shared, Cwd: "/work"}})
	if err != nil {
		test.Fatal(err)
	}
	reloaded, ok := NewWithDir(dir).GuestByToken(guest.Token)
	if !ok || !GuestAllowsSession(reloaded, "home", shared) {
		test.Fatal("grant lost after restart")
	}
	for _, item := range [][2]string{{"other", shared}, {"home", "dsh_" + shared[3:]}, {"home", "codex_" + shared[3:]}, {"home", shared[3:]}} {
		if GuestAllowsSession(reloaded, item[0], item[1]) {
			test.Fatalf("shared Pi grant leaked to %v", item)
		}
	}
}
