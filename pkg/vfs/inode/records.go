package inode

import (
	"sort"
	"strings"
)

// records is the records of a Residual by path, and an index of what is below a path, so that the records under a directory are found by walking down to them and not by looking at every record of the layer: a create asks for them (to clear what was recorded of the name before), and with every record looked at that is n of work for each of n creates, which took a third of the time of a run that made 40,000 files.
type records struct {
	byPath map[string]*ResidualRecord

	// below has, for a path that has a record or has one below it, the paths one step down that are the same: the records, and the directories between them, as a tree.  A path is in the set of its parent exactly when it has a record or has a path below it that does.
	below map[string]map[string]struct{}

	// links is the paths whose record says that the name is another name of a file (Link is not empty), which what a rename or a removal has to look through, and which there are few of
	links map[string]struct{}
}

// newRecords makes the index of m, which it keeps and which nothing else may change.
func newRecords(m map[string]*ResidualRecord) *records {
	s := &records{byPath: m, below: make(map[string]map[string]struct{}), links: make(map[string]struct{})}
	if s.byPath == nil {
		s.byPath = make(map[string]*ResidualRecord)
	}
	for p, rec := range s.byPath {
		s.attach(p)
		if rec.Link != "" {
			s.links[p] = struct{}{}
		}
	}
	return s
}

// parentOf is the path one step up, which is "/" for a path of one name, and for one that has no slash at all.
func parentOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "/"
}

// attach puts p, and the directories above it that were not, in the index.
func (s *records) attach(p string) {
	for c := p; c != "/"; {
		parent := parentOf(c)
		set := s.below[parent]
		if set == nil {
			set = make(map[string]struct{})
			s.below[parent] = set
		}
		if _, ok := set[c]; ok {
			return // it is there, and so is everything above it
		}
		set[c] = struct{}{}
		c = parent
	}
}

// detach takes p, and the directories above it that have nothing else, out of the index, after its record has gone.
func (s *records) detach(p string) {
	for c := p; c != "/"; {
		if _, has := s.byPath[c]; has || len(s.below[c]) > 0 {
			return
		}
		parent := parentOf(c)
		set := s.below[parent]
		delete(set, c)
		if len(set) == 0 {
			delete(s.below, parent)
		}
		c = parent
	}
}

func (s *records) get(p string) *ResidualRecord { return s.byPath[p] }

func (s *records) lookup(p string) (*ResidualRecord, bool) {
	rec, ok := s.byPath[p]
	return rec, ok
}

// put makes rec (which is not nil) the record for p.
func (s *records) put(p string, rec *ResidualRecord) {
	if _, had := s.byPath[p]; !had {
		s.attach(p)
	}
	s.byPath[p] = rec
	if rec.Link != "" {
		s.links[p] = struct{}{}
	} else {
		delete(s.links, p)
	}
}

// del takes the record for p away, if there is one.
func (s *records) del(p string) {
	if _, had := s.byPath[p]; !had {
		return
	}
	delete(s.byPath, p)
	delete(s.links, p)
	s.detach(p)
}

// under is, in order, the paths that have a record and are p or below it.
func (s *records) under(p string) []string {
	var out []string
	if _, ok := s.byPath[p]; ok {
		out = append(out, p)
	}
	for stack := []string{p}; len(stack) > 0; {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for c := range s.below[n] {
			if _, ok := s.byPath[c]; ok {
				out = append(out, c)
			}
			stack = append(stack, c)
		}
	}
	sort.Strings(out)
	return out
}
