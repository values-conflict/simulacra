package inode

import (
	"fmt"
	"maps"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// scanUnder is what Under was before the index: every record looked at, which is the answer that the index has to give.
func scanUnder(byPath map[string]*ResidualRecord, p string) []string {
	var out []string
	for k := range byPath {
		if k == p || p == "/" && k != "/" || strings.HasPrefix(k, p+"/") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// paths that a record can have in a layer, and ones that a file of the operator's or a library's caller could have given it: a name that is the front of another, a doubled slash, a trailing one, none at all
var oddPaths = []string{"/", "/a", "/ab", "/a/b", "/a/b/c", "/a/bc", "/a//b", "/a/b/", "/z/y/x/w", "/z", "plain", "/a/./b"}

func TestRecordsIndexAnswersWhatAScanDoes(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	byPath := make(map[string]*ResidualRecord)
	s := newRecords(nil)
	check := func(step string) {
		t.Helper()
		for _, p := range append([]string{"/q"}, oddPaths...) {
			if got, want := s.under(p), scanUnder(byPath, p); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: under(%q) = %v, a scan says %v", step, p, got, want)
			}
		}
		// the index is what a fresh one of the same records would be: nothing is left in it by what was taken out
		fresh := newRecords(maps.Clone(byPath))
		if !reflect.DeepEqual(s.below, fresh.below) || !reflect.DeepEqual(s.links, fresh.links) {
			t.Fatalf("%s: index %v and links %v, where a new one has %v and %v", step, s.below, s.links, fresh.below, fresh.links)
		}
	}
	for i := 0; i < 2000; i++ {
		p := oddPaths[rng.Intn(len(oddPaths))]
		step := fmt.Sprintf("step %d", i)
		if rng.Intn(3) == 0 {
			s.del(p)
			delete(byPath, p)
			step += " del " + p
		} else {
			rec := &ResidualRecord{}
			if rng.Intn(4) == 0 {
				rec.Link = "/a" // a name of a file
			}
			s.put(p, rec)
			byPath[p] = rec
			step += " put " + p
		}
		check(step)
	}
	for p := range byPath {
		s.del(p)
	}
	if len(s.below) != 0 || len(s.links) != 0 || len(s.byPath) != 0 {
		t.Errorf("everything was taken out and %v, %v, %v is left", s.byPath, s.below, s.links)
	}
}

func TestRecordsLookupAndTakeAwayWhatIsNotThere(t *testing.T) {
	s := newRecords(map[string]*ResidualRecord{"/a/b": {}})
	if rec, ok := s.lookup("/a/b"); !ok || rec == nil {
		t.Error("a record that was given is not there")
	}
	if rec, ok := s.lookup("/a"); ok || rec != nil || s.get("/a") != nil {
		t.Error("a directory that has only a record below it has none of its own")
	}
	s.del("/nothing") // takes nothing away
	s.del("/a")
	if got := s.under("/"); !reflect.DeepEqual(got, []string{"/a/b"}) {
		t.Errorf("under(/) = %v after taking away what was not there", got)
	}
	s.put("/a", &ResidualRecord{}) // a directory of the index that comes to have a record
	s.del("/a/b")
	if got := s.under("/"); !reflect.DeepEqual(got, []string{"/a"}) {
		t.Errorf("under(/) = %v, want the record of the directory that stays when what was below it goes", got)
	}
}

// Under and Links of a change are what the records say with the change's own sets and deletions over them.
func TestTxnUnderAndLinksAsTheChangeStands(t *testing.T) {
	r := New("", true)
	link := func(to string) *ResidualRecord { return &ResidualRecord{Link: to} }
	for p, rec := range map[string]*ResidualRecord{"/d": {}, "/d/a": link("/d"), "/d/b": {}, "/e": link("/d/b"), "/f": {}} {
		if err := r.Set(p, rec); err != nil {
			t.Fatal(err)
		}
	}
	err := r.Transact(func(tx *Txn) error {
		if got := tx.Links(); !reflect.DeepEqual(got, []string{"/d/a", "/e"}) {
			t.Errorf("Links = %v", got)
		}
		tx.Set("/d/a", &ResidualRecord{})       // no longer a name of another file
		tx.Set("/d/b", nil)                     // gone
		tx.Set("/d/c", link("/f"))              // new, and a name of another file
		tx.Set("/d/c/deep", &ResidualRecord{})  // new, below a path that is new
		tx.Set("/elsewhere", &ResidualRecord{}) // new, and not below /d
		tx.Set("/nothing", nil)                 // what has no record, deleted
		if got, want := tx.Under("/d"), []string{"/d", "/d/a", "/d/c", "/d/c/deep"}; !reflect.DeepEqual(got, want) {
			t.Errorf("Under(/d) = %v, want %v", got, want)
		}
		if got, want := tx.Links(), []string{"/d/c", "/e"}; !reflect.DeepEqual(got, want) {
			t.Errorf("Links = %v, want %v", got, want)
		}
		if got, want := tx.Under("/"), []string{"/d", "/d/a", "/d/c", "/d/c/deep", "/e", "/elsewhere", "/f"}; !reflect.DeepEqual(got, want) {
			t.Errorf("Under(/) = %v, want %v", got, want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := r.entries.under("/"), []string{"/d", "/d/a", "/d/c", "/d/c/deep", "/e", "/elsewhere", "/f"}; !reflect.DeepEqual(got, want) {
		t.Errorf("after it, under(/) = %v, want %v", got, want)
	}
	if len(r.entries.links) != 2 {
		t.Errorf("after it, the links are %v", r.entries.links)
	}
}

// A record that fails to be written is put back as it was, and the index with it.
func TestTransactThatFailsLeavesTheIndexAsItWas(t *testing.T) {
	path := t.TempDir() + "/" + ResidualFileName
	r := New(path, true)
	if err := r.Set("/a/b", &ResidualRecord{Link: "/x"}); err != nil {
		t.Fatal(err)
	}
	r.entries.put("/unwritable", unencodable()) // cannot be written, so nothing can
	err := r.Transact(func(tx *Txn) error {
		tx.Set("/a/b", nil)
		tx.Set("/a/c", &ResidualRecord{})
		return nil
	})
	if err == nil {
		t.Fatal("expected a failure")
	}
	if got := r.entries.under("/a"); !reflect.DeepEqual(got, []string{"/a/b"}) {
		t.Errorf("under(/a) = %v after the change failed, want it as it was", got)
	}
	if _, ok := r.entries.links["/a/b"]; !ok {
		t.Error("the link of /a/b is not in the index after the change failed")
	}
}
