// Package binfmt extracts structural information from ELF and PE binaries
// using only the standard library. Everything is read-only.
package binfmt

import (
	"debug/elf"
	"debug/pe"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Section describes one section of an executable.
type Section struct {
	Name    string  `json:"name"`
	Addr    uint64  `json:"addr"`
	Size    uint64  `json:"size"`
	Flags   string  `json:"flags"`
	Entropy float64 `json:"entropy,omitempty"`
}

// Info is the structural summary of an executable.
type Info struct {
	Format    string    `json:"format"` // ELF or PE
	Arch      string    `json:"arch"`
	Bits      int       `json:"bits"`
	Kind      string    `json:"kind"` // exec, shared, relocatable, dll...
	Entry     uint64    `json:"entry"`
	Stripped  bool      `json:"stripped"`
	Sections  []Section `json:"sections"`
	Imports   []string  `json:"imports,omitempty"`
	Libraries []string  `json:"libraries,omitempty"`
	Symbols   int       `json:"symbols"`
	Timestamp string    `json:"timestamp,omitempty"` // PE compile time (can be forged)
	Notes     []string  `json:"notes,omitempty"`
}

// Parse tries ELF then PE. It returns (nil, nil) if r is neither.
func Parse(r io.ReaderAt) (*Info, error) {
	if f, err := elf.NewFile(r); err == nil {
		defer f.Close()
		return parseELF(f), nil
	}
	if f, err := pe.NewFile(r); err == nil {
		defer f.Close()
		return parsePE(f), nil
	}
	return nil, nil
}

func parseELF(f *elf.File) *Info {
	in := &Info{Format: "ELF", Arch: f.Machine.String(), Entry: f.Entry}
	in.Bits = 32
	if f.Class == elf.ELFCLASS64 {
		in.Bits = 64
	}
	in.Kind = map[elf.Type]string{elf.ET_EXEC: "executable", elf.ET_DYN: "shared/PIE", elf.ET_REL: "relocatable", elf.ET_CORE: "core"}[f.Type]
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NULL {
			continue
		}
		fl := ""
		if s.Flags&elf.SHF_ALLOC != 0 {
			fl += "A"
		}
		if s.Flags&elf.SHF_WRITE != 0 {
			fl += "W"
		}
		if s.Flags&elf.SHF_EXECINSTR != 0 {
			fl += "X"
		}
		in.Sections = append(in.Sections, Section{Name: s.Name, Addr: s.Addr, Size: s.Size, Flags: fl})
		if fl == "AWX" {
			in.Notes = append(in.Notes, fmt.Sprintf("section %s is writable and executable", s.Name))
		}
	}
	syms, err := f.Symbols()
	in.Symbols = len(syms)
	in.Stripped = err != nil
	if dyn, err := f.ImportedSymbols(); err == nil {
		for _, s := range dyn {
			in.Imports = append(in.Imports, s.Name)
		}
		sort.Strings(in.Imports)
	}
	in.Libraries, _ = f.ImportedLibraries()
	for _, p := range f.Progs {
		if p.Type == elf.PT_GNU_STACK && p.Flags&elf.PF_X != 0 {
			in.Notes = append(in.Notes, "executable stack (PT_GNU_STACK has X)")
		}
	}
	return in
}

func parsePE(f *pe.File) *Info {
	in := &Info{Format: "PE", Arch: map[uint16]string{
		pe.IMAGE_FILE_MACHINE_I386: "x86", pe.IMAGE_FILE_MACHINE_AMD64: "x86-64",
		pe.IMAGE_FILE_MACHINE_ARM: "ARM", pe.IMAGE_FILE_MACHINE_ARM64: "ARM64"}[f.Machine]}
	if in.Arch == "" {
		in.Arch = fmt.Sprintf("0x%x", f.Machine)
	}
	in.Kind = "executable"
	if f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		in.Kind = "dll"
	}
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		in.Bits, in.Entry = 32, uint64(oh.AddressOfEntryPoint)
	case *pe.OptionalHeader64:
		in.Bits, in.Entry = 64, uint64(oh.AddressOfEntryPoint)
	}
	for _, s := range f.Sections {
		fl := ""
		if s.Characteristics&0x40000000 != 0 {
			fl += "R"
		}
		if s.Characteristics&0x80000000 != 0 {
			fl += "W"
		}
		if s.Characteristics&0x20000000 != 0 {
			fl += "X"
		}
		in.Sections = append(in.Sections, Section{Name: s.Name, Addr: uint64(s.VirtualAddress), Size: uint64(s.VirtualSize), Flags: fl})
		if fl == "RWX" {
			in.Notes = append(in.Notes, fmt.Sprintf("section %s is readable, writable and executable", s.Name))
		}
	}
	// debug/pe returns imports as "function:dll" and does not list libraries.
	if syms, err := f.ImportedSymbols(); err == nil {
		libs := map[string]bool{}
		for _, e := range syms {
			name, dll := e, ""
			if k := strings.LastIndexByte(e, ':'); k >= 0 {
				name, dll = e[:k], strings.ToLower(e[k+1:])
			}
			in.Imports = append(in.Imports, name)
			if dll != "" {
				libs[dll] = true
			}
		}
		sort.Strings(in.Imports)
		for l := range libs {
			in.Libraries = append(in.Libraries, l)
		}
		sort.Strings(in.Libraries)
	}
	in.Symbols = len(f.Symbols)
	if f.TimeDateStamp != 0 {
		in.Timestamp = time.Unix(int64(f.TimeDateStamp), 0).UTC().Format(time.RFC3339)
	}
	return in
}

// SuspiciousImports lists APIs commonly abused by malware/injectors. Each is
// only an indicator: plenty of benign programs use them too.
var SuspiciousImports = []string{
	"VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "WriteProcessMemory", "ReadProcessMemory",
	"CreateRemoteThread", "SetThreadContext", "QueueUserAPC", "NtUnmapViewOfSection", "OpenProcess",
	"SetWindowsHookExA", "SetWindowsHookExW", "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "IsDebuggerPresent",
	"CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW",
	"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW", "InternetReadFile", "WSAStartup",
	"RegSetValueExA", "RegSetValueExW", "AdjustTokenPrivileges", "CryptEncrypt",
	"ptrace", "dlopen", "mprotect", "execve", "system", "popen",
}
