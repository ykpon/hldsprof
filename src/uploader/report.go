package main

import (
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"sort"
)

type row = map[string]any
type sample struct {
	ms  float64
	loc location
}

func rank(counts map[location]int, n, limit int, cpu *float64, functions bool) []row {
	keys := make([]location, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if counts[a] != counts[b] {
			return counts[a] > counts[b]
		}
		if a.component != b.component {
			return a.component < b.component
		}
		return a.function < b.function
	})
	if limit > 0 && len(keys) > limit {
		keys = keys[:limit]
	}
	rows := make([]row, 0, len(keys))
	for _, k := range keys {
		fraction := float64(counts[k]) / float64(n)
		r := row{"component": k.component, "samples": counts[k], "percent": math.Round(10000*fraction) / 100}
		if functions {
			r["function"] = nil
			if k.function != "" {
				r["function"] = k.function
			}
		}
		if cpu != nil {
			r["estimated_cpu_ms"] = math.Round(1000*(*cpu)*fraction) / 1000
		}
		rows = append(rows, r)
	}
	return rows
}

func aggregate(samples []sample, limit int, cpu *float64, names *[]row) row {
	components, functions := map[location]int{}, map[location]int{}
	for _, s := range samples {
		components[location{s.loc.component, ""}]++
		functions[s.loc]++
	}
	n := len(samples)
	rows := rank(functions, n, limit, cpu, true)
	*names = append(*names, rows...)
	return row{"sample_count": n, "components": rank(components, n, 0, cpu, false), "functions": rows}
}

func number(r row, key string) float64 {
	v, _ := r[key].(float64)
	return v
}

func summarize(data []byte) ([]byte, error) {
	var raw struct {
		Schema    int
		Samples   [][2]float64
		Maps, Jit []mapping
		Scopes    []row
		Sampling  struct{ Overwritten uint64 }
		Duration  float64 `json:"duration_ms"`
		CPU       float64 `json:"main_thread_cpu_ms"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw.Schema != 1 || raw.Samples == nil || raw.Scopes == nil {
		return nil, errors.New("expected raw HLDS profile")
	}
	// Retain original counters, with no conversion of 64-bit values.
	var result map[string]json.RawMessage
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	var frames map[string]json.RawMessage
	var gaps []row
	if json.Unmarshal(result["frames"], &frames) != nil || json.Unmarshal(frames["slowest"], &gaps) != nil || gaps == nil {
		return nil, errors.New("missing frame data")
	}
	for _, key := range []string{"pid", "samples", "maps", "jit", "scopes"} {
		delete(result, key)
	}
	symbols := map[string][]symbol{}
	inventory := make([]row, 0)
	for _, m := range raw.Maps {
		if _, ok := symbols[m.Path]; ok || !filepath.IsAbs(m.Path) {
			continue
		}
		symbols[m.Path] = readSymbols(m.Path)
		inventory = append(inventory, row{"path": m.name(), "kind": kind(m.Path), "has_function_symbols": len(symbols[m.Path]) > 0})
	}
	sort.SliceStable(inventory, func(i, j int) bool { return inventory[i]["path"].(string) < inventory[j]["path"].(string) })
	samples := make([]sample, len(raw.Samples))
	cache := map[uint64]location{}
	for i, pair := range raw.Samples {
		pc := uint64(pair[1])
		loc, ok := cache[pc]
		if !ok {
			loc = resolve(pc, raw.Jit, raw.Maps, symbols)
			cache[pc] = loc
		}
		samples[i] = sample{pair[0], loc}
	}
	var names []row
	var cpuTime *float64
	if raw.Sampling.Overwritten == 0 {
		cpuTime = &raw.CPU
	}
	cpu := aggregate(samples, 40, cpuTime, &names)
	// A smaller library can be absent from the global top 40. Keep its
	// own leading symbols, still relative to the whole capture.
	perFile := make(map[string]map[location]int)
	for _, s := range samples {
		if perFile[s.loc.component] == nil {
			perFile[s.loc.component] = make(map[location]int)
		}
		perFile[s.loc.component][s.loc]++
	}
	for _, lib := range inventory {
		if hits := perFile[lib["path"].(string)]; len(hits) > 0 {
			rows := rank(hits, len(samples), 12, cpuTime, true)
			lib["sampled_functions"] = rows
			names = append(names, rows...)
		}
	}
	if raw.Duration > 0 && cpuTime != nil {
		var bins [60]int
		for _, s := range samples {
			bins[min(59, max(0, int(60*s.ms/raw.Duration)))]++
		}
		cpu["samples_by_time"] = bins
	}
	for _, gap := range gaps {
		if gap == nil {
			return nil, errors.New("invalid gap")
		}
		at := func(t float64) int { return sort.Search(len(samples), func(i int) bool { return samples[i].ms >= t }) }
		lo, hi := at(number(gap, "start_ms")), at(number(gap, "end_ms"))
		if hi < lo {
			return nil, errors.New("invalid gap interval")
		}
		gap["cpu"] = aggregate(samples[lo:hi], 8, nil, &names)
		gap["wall_minus_thread_cpu_ms"] = math.Round(1000*max(0, number(gap, "wall_ms")-number(gap, "thread_cpu_ms"))) / 1000
	}
	demangle(names)
	for _, scope := range raw.Scopes {
		if calls := number(scope, "calls"); calls > 0 {
			scope["avg_wall_ms"] = math.Round(1000*number(scope, "total_wall_ms")/calls) / 1000
		}
	}
	sort.SliceStable(raw.Scopes, func(i, j int) bool {
		return number(raw.Scopes[i], "max_wall_ms") > number(raw.Scopes[j], "max_wall_ms")
	})
	var err error
	if frames["slowest"], err = json.Marshal(gaps); err != nil {
		return nil, err
	}
	for key, value := range (row{"frames": frames, "scope_timing": raw.Scopes, "native_inventory": inventory, "cpu": cpu}) {
		if result[key], err = json.Marshal(value); err != nil {
			return nil, err
		}
	}
	return json.Marshal(result)
}
