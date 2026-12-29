package failover

import (
	"slices"
	"testing"
)

func TestLoadOrder(t *testing.T) {
	names := []Candidate{{Server: "busy"}, {Server: "unknown"}, {Server: "light"}, {Server: "near"}}
	loads := map[string]int{"busy": 90, "light": 1, "near": 11}
	for _, pick := range []int{0, 1} {
		list := slices.Clone(names)
		ByLoad(list, loads, func(n int) int { return pick % n })
		if list[0] != names[2+pick] || list[1] != names[3-pick] || list[2] != names[0] || list[3] != names[1] {
			t.Fatal(list)
		}
	}
	loads["near"] = 50
	for draw := range 4 {
		list := slices.Clone(names)
		ByLoad(list, loads, func(int) int { return draw })
		if (draw == 0) != (list[0].Server == "near") || list[2].Server != "busy" {
			t.Fatal(draw, list)
		}
	}
	list := slices.Clone(names)
	ByLoad(list, map[string]int{"busy": 1}, nil)
	if !slices.Equal(list, names) {
		t.Fatal(list)
	}
	got := Prefer(list, []string{"missing", "light", "light", "busy"})
	if !slices.Equal(got, []Candidate{names[2], names[0], names[1], names[3]}) {
		t.Fatal(got)
	}
}
