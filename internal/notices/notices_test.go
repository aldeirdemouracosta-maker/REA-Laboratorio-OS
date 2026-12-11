package notices

import "testing"

func ids(ns []Notice) map[string]bool {
	m := map[string]bool{}
	for _, n := range ns {
		m[n.ID] = true
	}
	return m
}

func TestFreshLiveSystem(t *testing.T) {
	m := ids(Build(State{OnLive: true, HasReaNet: true}))
	for _, want := range []string{"llm-none", "ghidra-missing", "no-persistence", "net-blocked", "no-samples"} {
		if !m[want] {
			t.Fatalf("missing %s: %v", want, m)
		}
	}
}

func TestNoticesDisappearWhenResolved(t *testing.T) {
	m := ids(Build(State{Backends: []Backend{{Kind: "ollama", Models: []string{"m"}}}, GhidraFound: true, OnLive: true, HasPersistence: true, SampleCount: 3}))
	if len(m) != 0 {
		t.Fatalf("expected none, got %v", m)
	}
}

func TestBackendWithoutModel(t *testing.T) {
	m := ids(Build(State{Backends: []Backend{{Kind: "ollama"}}, GhidraFound: true, SampleCount: 1}))
	if !m["llm-no-models"] || m["llm-none"] {
		t.Fatal(m)
	}
}

func TestNetCommandsOnlyWithReaNet(t *testing.T) {
	for _, n := range Build(State{HasReaNet: false}) {
		if n.ID == "llm-none" && len(n.Commands) != 0 {
			t.Fatal("rea-net hints shown without rea-net")
		}
	}
}
