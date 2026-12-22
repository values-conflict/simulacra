package inode

import (
	"bytes"
	"fmt"
	"maps"
	"math/rand"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-json-experiment/json"
	"github.com/values-conflict/simulacra/internal/scaling"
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

// oracleMarshal is how the file was made before the text of each record was kept: the whole document encoded at once, which the file that is made from the kept text has to be the same as, byte for byte.
func oracleMarshal(r *Residual) ([]byte, error) {
	file := residualFile{Version: ResidualVersion, Entries: make(map[string]*ResidualRecord, len(r.entries.byPath))}
	for p, rec := range r.entries.byPath {
		if utf8.ValidString(p) {
			file.Entries[p] = rec.forDisk()
			continue
		}
		if file.Raw == nil {
			file.Raw = make(map[string]*ResidualRecord)
		}
		file.Raw[rawName(p)] = rec.forDisk()
	}
	return json.Marshal(file, json.Deterministic(true), json.FormatNilSliceAsNull(true))
}

func TestFileFromKeptTextIsTheFileMadeAtOnce(t *testing.T) {
	pool := []string{"/", "/a", "/a/b", "/a/b-c", "/a-b", "/é", "/\uFF5E", "/😀", "/z", "/with\"quote", "/ctrl\x01", "/tab\tname", "/a\xff", "/a\xfe/b", "/\xc3", "/a/b/c/d"}
	rng := rand.New(rand.NewSource(7))
	record := func() *ResidualRecord {
		rec := &ResidualRecord{}
		if rng.Intn(2) == 0 {
			rec.UID, rec.GID = uintp(uint32(rng.Intn(5))), uintp(uint32(rng.Intn(5)))
		}
		if rng.Intn(3) == 0 {
			rec.Xattrs = map[string][]byte{"user.a": []byte("x"), "user.gone": nil}
			if rng.Intn(2) == 0 {
				rec.Xattrs["user.\xff"] = []byte("raw name")
			}
		}
		if rng.Intn(4) == 0 {
			rec.Link = "/a"
		}
		if rng.Intn(5) == 0 {
			rec.Whiteout = true
		}
		if rec.Empty() {
			rec.Opaque = true
		}
		return rec
	}
	r := New("", true)
	for i := 0; i < 1500; i++ {
		p := pool[rng.Intn(len(pool))]
		switch rng.Intn(5) {
		case 0:
			r.Remove(p) //nolint:errcheck // in memory
		case 1:
			r.Transact(func(tx *Txn) error { //nolint:errcheck // in memory
				tx.Set(p, record())
				tx.Set(pool[rng.Intn(len(pool))], nil)
				return nil
			})
		default:
			r.Set(p, record()) //nolint:errcheck // in memory
		}
		if rng.Intn(4) != 0 && i%50 != 49 {
			continue // the text is kept over several changes, and asked for only some of the time
		}
		r.mu.Lock()
		got, err1 := r.marshalLocked()
		want, err2 := oracleMarshal(r)
		r.mu.Unlock()
		if err1 != nil || err2 != nil {
			t.Fatalf("step %d: %v, %v", i, err1, err2)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("step %d:\n got %s\nwant %s", i, got, want)
		}
	}
	// what is written is what is read back
	back, err := parse(marshaled(t, r))
	if err != nil || len(back) != len(r.entries.byPath) {
		t.Errorf("parse of what was written: %v, %d records, want %d", err, len(back), len(r.entries.byPath))
	}
}

func marshaled(t *testing.T, r *Residual) []byte {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	b, err := r.marshalLocked()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Asking for the paths in order is the same whether they were sorted all at once or merged in a few at a time.
func TestPathsInOrderAfterChanges(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	s := newRecords(nil)
	for i := 0; i < 3000; i++ {
		p := fmt.Sprintf("/d%d/f%d", rng.Intn(30), rng.Intn(30))
		if rng.Intn(3) == 0 {
			s.del(p)
		} else {
			s.put(p, &ResidualRecord{})
		}
		if rng.Intn(7) == 0 {
			got := s.paths()
			want := slices.Sorted(maps.Keys(s.byPath))
			if !slices.Equal(got, want) {
				t.Fatalf("step %d: paths = %v, want %v", i, got, want)
			}
		}
	}
}

// BenchmarkFlush is what a flush costs when a few records have changed since the last, for layers of different sizes: the text of the others is kept, so it is the copying of them and the write that remain.
func BenchmarkFlush(b *testing.B) {
	for _, n := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprintf("records=%d", n), func(b *testing.B) {
			r := New(filepath.Join(b.TempDir(), ResidualFileName), true)
			r.SetDelay(time.Hour) // the changes wait for Save
			for i := 0; i < n; i++ {
				r.Set(fmt.Sprintf("/d%d/f%d", i/100, i), &ResidualRecord{UID: uintp(0), GID: uintp(0)}) //nolint:errcheck // the first one is written, the rest wait
			}
			if err := r.Save(); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for k := 0; k < 10; k++ {
					r.Set(fmt.Sprintf("/d%d/f%d", (i+k)%(n/100), (i+k)%n), &ResidualRecord{UID: uintp(uint32(i))}) //nolint:errcheck // waits for Save
				}
				if err := r.Save(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkCreateAndRemove is what the Residual's part of making a file and removing it costs a layer of n records (one that is in memory, so that it is the index that is timed): the records that are links, which a create looks at to see what it takes over, and the record.  It must not grow with n: a look at every record at each create made a build that made 40000 files take twice as long as one of 20000 would.
func BenchmarkCreateAndRemove(b *testing.B) {
	for _, n := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprintf("records=%d", n), func(b *testing.B) {
			op := createAndRemove(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := op(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// createAndRemove is a layer of n records, and the Residual's part of making a file in it and removing it.
func createAndRemove(tb testing.TB, n int) scaling.Op {
	r := New("", true)
	for i := 0; i < n; i++ {
		if err := r.Set(fmt.Sprintf("/d%d/f%d", i/100, i), &ResidualRecord{UID: uintp(0), GID: uintp(0)}); err != nil {
			tb.Fatal(err)
		}
	}
	return func() error {
		if err := r.Transact(func(tx *Txn) error {
			tx.Links()
			tx.Set("/d0/new", &ResidualRecord{UID: uintp(1), GID: uintp(1)})
			return nil
		}); err != nil {
			return err
		}
		return r.Transact(func(tx *Txn) error {
			tx.Under("/d0/new")
			tx.Set("/d0/new", nil)
			return nil
		})
	}
}

// What BenchmarkCreateAndRemove shows, as a test: a create and a removal cost the same in a layer of ten times the records, to within what the cache of a larger one costs (a look at every record is ten times as much).
func TestCreateAndRemoveDoNotGrowWithTheLayer(t *testing.T) {
	scaling.Level(t, 1000, 10000, 5, createAndRemove)
}
