package inode

import (
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/go-json-experiment/json"
)

// records is the records of a Residual by path, and an index of what is below a path, so that the records under a directory are found by walking down to them and not by looking at every record of the layer: a create asks for them (to clear what was recorded of the name before), and with every record looked at that is n of work for each of n creates, which took a third of the time of a run that made 40,000 files.
type records struct {
	byPath map[string]*ResidualRecord

	// below has, for a path that has a record or has one below it, the paths one step down that are the same: the records, and the directories between them, as a tree.  A path is in the set of its parent exactly when it has a record or has a path below it that does.
	below map[string]map[string]struct{}

	// links is the paths whose record says that the name is another name of a file (Link is not empty), which what a rename or a removal has to look through, and which there are few of
	links map[string]struct{}

	// What the file is made of, kept from one write to the next so that a write costs what has changed, and the copying of the rest, and not the encoding of every record again (a flush of 100,000 records was 150 milliseconds of encoding, with the lock that every path resolution takes held): the text of the file for each path that is UTF-8 (its name and its record, as they are written), those paths in order as of the last time they were asked for, and the ones that came or went since.  The paths that are not UTF-8 are the file's "raw" member, which there are few of, and are encoded each time.
	member  map[string][]byte
	order   []string
	ordered bool
	moved   map[string]struct{}
	raw     map[string]struct{}
}

// newRecords makes the index of m, which it keeps and which nothing else may change.
func newRecords(m map[string]*ResidualRecord) *records {
	s := &records{byPath: m, below: make(map[string]map[string]struct{}), links: make(map[string]struct{}), member: make(map[string][]byte), moved: make(map[string]struct{}), raw: make(map[string]struct{})}
	if s.byPath == nil {
		s.byPath = make(map[string]*ResidualRecord)
	}
	for p, rec := range s.byPath {
		s.attach(p)
		if rec.Link != "" {
			s.links[p] = struct{}{}
		}
		if !utf8.ValidString(p) {
			s.raw[p] = struct{}{}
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
		s.moved[p] = struct{}{}
		if !utf8.ValidString(p) {
			s.raw[p] = struct{}{}
		}
	}
	delete(s.member, p)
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
	delete(s.member, p)
	delete(s.raw, p)
	s.moved[p] = struct{}{}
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

// paths is the paths that are UTF-8, in byte order, which is the order that the file has them in.  What came or went since the last time is merged into the order that was kept, so that it costs the walk through them and the sorting of what changed, and not the sorting of them all.
func (s *records) paths() []string {
	if !s.ordered {
		s.order = s.order[:0]
		for p := range s.byPath {
			if _, raw := s.raw[p]; !raw {
				s.order = append(s.order, p)
			}
		}
		sort.Strings(s.order)
		s.ordered = true
		clear(s.moved)
		return s.order
	}
	if len(s.moved) == 0 {
		return s.order
	}
	var adds []string
	for p := range s.moved {
		_, there := s.byPath[p]
		_, raw := s.raw[p]
		if there && !raw {
			adds = append(adds, p)
		}
	}
	sort.Strings(adds)
	merged := make([]string, 0, len(s.order)+len(adds))
	i, j := 0, 0
	for {
		for i < len(s.order) {
			if _, moved := s.moved[s.order[i]]; !moved {
				break
			}
			i++ // gone, or in adds again
		}
		switch {
		case i == len(s.order) && j == len(adds):
			s.order = merged
			clear(s.moved)
			return s.order
		case j == len(adds) || i < len(s.order) && s.order[i] < adds[j]:
			merged = append(merged, s.order[i])
			i++
		default:
			merged = append(merged, adds[j])
			j++
		}
	}
}

// text is what the file has for p, which has to be a path that is UTF-8 and has a record: its name and its record, as they are written.
func (s *records) text(p string) ([]byte, error) {
	if b, ok := s.member[p]; ok {
		return b, nil
	}
	b, err := json.Marshal(map[string]*ResidualRecord{p: s.byPath[p].forDisk()}, json.Deterministic(true), json.FormatNilSliceAsNull(true))
	if err != nil {
		return nil, err
	}
	b = b[1 : len(b)-1] // without the braces of the object that it was made in
	s.member[p] = b
	return b, nil
}
