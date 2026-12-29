package failover

import "slices"

// ByLoad orders the eligible names once when starting an episode. Unknown
// loads come last, still in circular name order. Draw from the lightest
// group (within ten percentage points of the minimum). Even a lone
// favorite shares some starts with the runner-up.
func ByLoad(list []Candidate, loads map[string]int, draw func(int) int) {
	if len(loads) < 2 {
		return
	}
	load := func(c Candidate) int {
		if n, ok := loads[c.Server]; ok {
			return n
		}
		return 101
	}
	slices.SortStableFunc(list, func(a, b Candidate) int { return load(a) - load(b) })
	if len(list) < 2 || load(list[1]) > 100 {
		return
	}
	n := 1
	for n < len(list) && load(list[n]) <= min(100, load(list[0])+10) {
		n++
	}
	if n == 1 {
		// Limit the runner-up's share to its reported spare capacity.
		if draw(100) < min(25, 100-load(list[1])) {
			list[0], list[1] = list[1], list[0]
		}
		return
	}
	// Sample without replacement, only as far as the episode can go.
	for i := 0; i < min(n, MaxTries); i++ {
		j := i + draw(n-i)
		list[i], list[j] = list[j], list[i]
	}
}

// Prefer moves still eligible names to the front in their saved order.
// A saved name cannot authorize a missing, moved or already tried server.
func Prefer(list []Candidate, order []string) []Candidate {
	next := 0
	for _, name := range order {
		for i := next; i < len(list); i++ {
			if list[i].Server == name {
				c := list[i]
				copy(list[next+1:i+1], list[next:i])
				list[next] = c
				next++
				break
			}
		}
	}
	return list
}
