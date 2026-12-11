package main

import (
	"bytes"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type mapping struct {
	Begin, End, Offset  uint64
	Path, Plugin, Label string
}

func (m mapping) name() string {
	if m.Label != "" {
		return filepath.Base(m.Label)
	}
	return filepath.Base(m.Path)
}

type symbol struct {
	start, end uint64
	name       string
}

// Store file offsets so a shared library can be mapped at any address.
func readSymbols(path string) []symbol {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := elf.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var entries []symbol
	for _, load := range []func() ([]elf.Symbol, error){f.Symbols, f.DynamicSymbols} {
		list, err := load()
		if err != nil {
			continue
		}
		for _, s := range list {
			if s.Size == 0 || s.Section == elf.SHN_UNDEF || elf.ST_TYPE(s.Info) != elf.STT_FUNC {
				continue
			}
			for _, p := range f.Progs {
				if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && s.Value >= p.Vaddr && s.Value-p.Vaddr < p.Filesz {
					start := p.Off + (s.Value - p.Vaddr)
					entries = append(entries, symbol{start, start + s.Size, s.Name})
					break
				}
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].start == entries[j].start {
			return entries[i].end < entries[j].end
		}
		return entries[i].start < entries[j].start
	})
	return entries
}

func kind(path string) string {
	name := filepath.Base(path)
	switch {
	case strings.Contains(name, "_amxx_i386.so"):
		return "amxx_module"
	case strings.Contains(path, "/addons/"):
		return "metamod_extension"
	case name == "hlds_linux" || name == "engine_i486.so" || name == "engine_i686.so" || name == "engine_amd.so":
		return "hlds"
	case name == "cs.so" || name == "cs_i386.so":
		return "game_dll"
	default:
		return "native_library"
	}
}

type location struct{ component, function string }

func resolve(pc uint64, jit, maps []mapping, libraries map[string][]symbol) location {
	for _, r := range jit {
		if r.Begin <= pc && pc < r.End {
			return location{filepath.Base(r.Plugin), ""}
		}
	}
	for _, r := range maps {
		if r.Begin > pc || pc >= r.End {
			continue
		}
		if r.Path == "" {
			return location{"[anonymous]", ""}
		}
		loc := location{r.name(), ""}
		off := r.Offset + (pc - r.Begin)
		syms := libraries[r.Path]
		i := sort.Search(len(syms), func(i int) bool { return syms[i].start > off }) - 1
		if i >= 0 && off < syms[i].end {
			loc.function = syms[i].name
		}
		return loc
	}
	return location{"[unmapped]", ""}
}

// Optional C++ pretty names. ELF lookup works without binutils.
func demangle(rows []row) {
	var input bytes.Buffer
	var targets []row
	for _, r := range rows {
		name, _ := r["function"].(string)
		if strings.HasPrefix(name, "_Z") && !strings.ContainsAny(name, "\r\n") {
			input.WriteString(name + "\n")
			targets = append(targets, r)
		}
	}
	if len(targets) == 0 {
		return
	}
	cmd := exec.Command("/usr/bin/c++filt")
	cmd.Stdin = &input
	output, err := cmd.Output()
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(lines) == len(targets) {
		for i, r := range targets {
			r["function"] = lines[i]
		}
	}
}
