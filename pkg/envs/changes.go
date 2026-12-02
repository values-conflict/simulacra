package envs

import (
	"fmt"
	"strings"
)

// Change is one ordered edit to an environment, as expressed by the --env and --env-unset flags.
type Change struct {
	Key string
	// Value is the value to set; nil copies Key from the source environment.  Ignored when Unset.
	Value *string
	Unset bool
}

// ParseSet parses "KEY=VAL" (set) or "KEY" (copy KEY from the source environment).
func ParseSet(arg string) (Change, error) {
	key, val, set := strings.Cut(arg, "=")
	if key == "" {
		return Change{}, fmt.Errorf("invalid --env value %q: KEY must not be empty", arg)
	}
	if !set {
		return Change{Key: key}, nil
	}
	return Change{Key: key, Value: &val}, nil
}

// ParseUnset parses the name of a variable to remove.
func ParseUnset(arg string) (Change, error) {
	if arg == "" {
		return Change{}, fmt.Errorf("invalid --env-unset value %q: KEY must not be empty", arg)
	}
	if strings.Contains(arg, "=") {
		return Change{}, fmt.Errorf("invalid --env-unset value %q: KEY must not contain '='; did you mean --env-unset KEY (without a value)?", arg)
	}
	return Change{Key: arg, Unset: true}, nil
}

// Apply returns env with changes made in order, so that the last change to a key wins.  A copy of a key that source does not have changes nothing.
func Apply(env []string, changes []Change, source []string) []string {
	for _, c := range changes {
		switch {
		case c.Unset:
			env = Unset(env, c.Key)
		case c.Value != nil:
			env = Set(env, c.Key, *c.Value)
		default:
			if val, ok := Get(source, c.Key); ok {
				env = Set(env, c.Key, val)
			}
		}
	}
	return env
}
