package envs

import (
	"reflect"
	"testing"
)

func TestSet(t *testing.T) {
	cases := []struct {
		name string
		env  []string
		key  string
		val  string
		want []string
	}{
		{"append to empty", nil, "FOO", "bar", []string{"FOO=bar"}},
		{"append new key", []string{"A=1"}, "B", "2", []string{"A=1", "B=2"}},
		{"replace existing", []string{"A=1", "B=2"}, "A", "9", []string{"B=2", "A=9"}},
		{"replace only duplicate wins as single entry", []string{"A=1", "A=2"}, "A", "9", []string{"A=9"}},
		{"value may contain equals signs", []string{"A=1"}, "A", "x=y", []string{"A=x=y"}},
		{"empty value", nil, "A", "", []string{"A="}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Set(c.env, c.key, c.val)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("Set(%v, %q, %q) = %v, want %v", c.env, c.key, c.val, got, c.want)
			}
		})
	}
}

func TestSetSequentialCallsStayCollapsed(t *testing.T) {
	env := []string{"A=1"}
	env = Set(env, "A", "2")
	env = Set(env, "A", "3")
	env = Set(env, "B", "x")
	want := []string{"A=3", "B=x"}
	if !reflect.DeepEqual(env, want) {
		t.Errorf("after repeated Set calls, got %v, want %v", env, want)
	}
}

func TestUnset(t *testing.T) {
	cases := []struct {
		name string
		env  []string
		key  string
		want []string
	}{
		{"remove only entry", []string{"A=1"}, "A", []string{}},
		{"remove one of several", []string{"A=1", "B=2", "C=3"}, "B", []string{"A=1", "C=3"}},
		{"key not present is a no-op", []string{"A=1"}, "Z", []string{"A=1"}},
		{"removes all duplicates", []string{"A=1", "A=2", "B=3"}, "A", []string{"B=3"}},
		{"removes three-way duplicates", []string{"A=1", "A=2", "A=3", "B=4"}, "A", []string{"B=4"}},
		{"prefix collision is not a match", []string{"ABC=1"}, "AB", []string{"ABC=1"}},
		{"empty env", nil, "A", []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Unset(c.env, c.key)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("Unset(%v, %q) = %v, want %v", c.env, c.key, got, c.want)
			}
		})
	}
}

func TestGet(t *testing.T) {
	cases := []struct {
		name      string
		env       []string
		key       string
		wantVal   string
		wantFound bool
	}{
		{"found", []string{"A=1"}, "A", "1", true},
		{"not found", []string{"A=1"}, "Z", "", false},
		{"last occurrence wins", []string{"A=1", "A=2"}, "A", "2", true},
		{"last of three occurrences wins", []string{"A=1", "A=2", "A=3"}, "A", "3", true},
		{"empty value", []string{"A="}, "A", "", true},
		{"value contains equals", []string{"A=x=y"}, "A", "x=y", true},
		{"empty env", nil, "A", "", false},
		{"prefix collision is not a match", []string{"ABC=1"}, "AB", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotVal, gotFound := Get(c.env, c.key)
			if gotVal != c.wantVal || gotFound != c.wantFound {
				t.Errorf("Get(%v, %q) = (%q, %v), want (%q, %v)", c.env, c.key, gotVal, gotFound, c.wantVal, c.wantFound)
			}
		})
	}
}
