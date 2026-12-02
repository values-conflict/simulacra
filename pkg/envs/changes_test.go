package envs

import (
	"slices"
	"testing"
)

func TestApply(t *testing.T) {
	source := []string{"HOME=/root", "TERM=xterm"}
	tests := []struct {
		name string
		base []string
		args []string // "-KEY" unsets, anything else sets
		want []string
	}{
		{"set", nil, []string{"FOO=bar"}, []string{"FOO=bar"}},
		{"last set wins", nil, []string{"FOO=bar", "FOO=baz"}, []string{"FOO=baz"}},
		{"set then unset", nil, []string{"FOO=bar", "-FOO"}, nil},
		{"unset then set", nil, []string{"-FOO", "FOO=bar"}, []string{"FOO=bar"}},
		{"empty value", nil, []string{"FOO="}, []string{"FOO="}},
		{"copy from source", nil, []string{"TERM"}, []string{"TERM=xterm"}},
		{"copy a key the source lacks", []string{"A=1"}, []string{"NOPE"}, []string{"A=1"}},
		{"unset then copy", []string{"HOME=/root"}, []string{"-HOME", "HOME"}, []string{"HOME=/root"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var changes []Change
			for _, arg := range tt.args {
				parse := ParseSet
				if arg[0] == '-' {
					parse, arg = ParseUnset, arg[1:]
				}
				c, err := parse(arg)
				if err != nil {
					t.Fatal(err)
				}
				changes = append(changes, c)
			}
			if got := Apply(tt.base, changes, source); !slices.Equal(got, tt.want) {
				t.Errorf("Apply = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name  string
		parse func(string) (Change, error)
		arg   string
	}{
		{"set without key", ParseSet, "=v"},
		{"set empty", ParseSet, ""},
		{"unset with value", ParseUnset, "A=1"},
		{"unset empty", ParseUnset, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if c, err := tt.parse(tt.arg); err == nil {
				t.Errorf("parse(%q) = %+v, want an error", tt.arg, c)
			}
		})
	}
}
