// Package envs provides helpers for manipulating KEY=VALUE environment variable slices.
package envs

import "strings"

// Set returns a new slice with key set to val, replacing any existing entries for key.
// If key is not present, val is appended.  The returned slice always contains exactly one entry for key.
func Set(env []string, key, val string) []string {
	out := Unset(env, key)
	return append(out, key+"="+val)
}

// Unset returns a new slice with all entries for key removed.
func Unset(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, e := range env {
		if !strings.HasPrefix(e, prefix) {
			out = append(out, e)
		}
	}
	return out
}

// Get returns the value for key and whether it was found.
// When key appears more than once, the last occurrence wins.
func Get(env []string, key string) (string, bool) {
	prefix := key + "="
	val := ""
	found := false
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			val = e[len(prefix):]
			found = true
		}
	}
	return val, found
}
