// Command covmerge says what the coverage profiles of the test job's legs reach together.  Each leg uploads one (`coverage-NAME.out`, the text format of `go tool covdata textfmt`), and a leg's figure is what its own machine, kernel and confinement allowed and what its skips left: a statement that one leg misses and another runs is a gap in the leg, and one that no leg runs is a gap in the tests.
//
// A statement is covered if any leg ran it, which needs the legs to have the same blocks.  Go versions cut a function into blocks differently, so the legs that are put together are the ones that are known to be built by the same version, which the caller names with `-leg`; a profile that is cut differently from the first is an error, and not a leg that is quietly left out.  Only code that some leg builds is in a profile, so code that no leg builds (a file for an architecture that no hosted runner has) is not counted.
//
//	covmerge [-o merged.out] [-src DIR] [-top N] [-leg GLOB]... DIRECTORY-OR-FILE...
//
// It reads each file that it is given, and every `*.out` below each directory, of the legs that match a `-leg` (all of them, if there is none), writes a report in Markdown to its output, and fails if it finds no profile or one that it cannot read, or if a comment is out of date (after it has written the report and the profile).
//
// Not every statement that no leg runs is a gap that a test is to fill: the branch for a call that has no reason to fail, failing, is one that no test is to arrange, and the code says so with a comment at the end of its line (`if err != nil { // coverage exception: the descriptor was opened a moment ago`).  The report reads those comments from the sources in `-src` (the module's directory, the current one if it is not given) and tells the statements that a comment excuses from the ones that are open, where the figures stay what the legs ran: an excuse does not count as a run, and the profile that `-o` writes has none.  A comment that excuses statements that a leg ran, or that is on no statement that the profiles have, is listed, since it is out of date, and the command fails for it, so that an excuse that a test has made unneeded is taken out.  A statement that only a race reaches may be reached by a run that is lucky, which says nothing of the comment: `coverage exception (timing)` is for it, and is not out of date for code that a leg ran.
package main

import (
	"bufio"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func main() {
	out := flag.String("o", "", "write the profile of the legs together to `file`")
	top := flag.Int("top", 15, "list this many of the files with the most statements that no leg ran")
	src := flag.String("src", ".", "read the `directory` of the module's sources for the comments that excuse a statement (empty: none)")
	var legs []string
	flag.Func("leg", "use only the legs whose name matches the `glob` (the NAME of `coverage-NAME.out`); may be given more than once", func(glob string) error {
		if _, err := path.Match(glob, ""); err != nil {
			return err
		}
		legs = append(legs, glob)
		return nil
	})
	flag.Parse()
	if err := run(os.Stdout, *out, *src, *top, legs, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "covmerge:", err)
		os.Exit(1)
	}
}

func run(w io.Writer, out, src string, top int, legs, paths []string) error {
	profiles, err := load(paths, out, legs)
	if err != nil {
		return err
	}
	s, err := together(profiles)
	if err != nil {
		return err
	}
	module := moduleOf(profiles)
	if src != "" {
		if module, err = moduleAt(src); err != nil {
			return err
		}
		if err := s.excuse(src, module); err != nil {
			return err
		}
	}
	fmt.Fprint(w, "## What the legs cover together\n\n")
	s.report(w, module, top)
	if out != "" {
		if err := s.writeProfileTo(out); err != nil {
			return err
		}
	}
	if stale, unheld := s.outOfDate(); len(stale)+len(unheld) > 0 {
		return fmt.Errorf("%w: %d of them, listed in the report", errOutOfDate, len(stale)+len(unheld))
	}
	return nil
}

// writeProfileTo writes the profile to the file at path.
func (s *set) writeProfileTo(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := s.writeProfile(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// errOutOfDate is what the command fails with when a comment is no use, after it has written what it was asked to.
var errOutOfDate = errors.New("a `coverage exception` comment is out of date")

// A block is a run of statements that Go counts together, named by where it is.  The count of its statements is part of what it is, so that two profiles that cut a file differently never agree on one.
type block struct {
	loc   string // file:line.column,line.column
	stmts int
}

func (b block) file() string { return b.loc[:strings.LastIndexByte(b.loc, ':')] }
func (b block) pkg() string  { return path.Dir(b.file()) }

// position is where a block starts and ends, and whether loc says so.
func position(loc string) (file string, pos [4]int, ok bool) {
	colon := strings.LastIndexByte(loc, ':')
	if colon < 1 {
		return "", pos, false
	}
	n, err := fmt.Sscanf(loc[colon+1:], "%d.%d,%d.%d", &pos[0], &pos[1], &pos[2], &pos[3])
	return loc[:colon], pos, err == nil && n == 4
}

// A profile is what one leg reached: every block that its build has, and whether the run reached it.
type profile struct {
	leg string
	ran map[block]bool
}

func parse(leg string, r io.Reader) (*profile, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	p := &profile{leg: leg, ran: map[block]bool{}}
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if n == 1 {
			if !strings.HasPrefix(line, "mode: ") {
				return nil, fmt.Errorf("line 1: %q is not a mode line", line)
			}
			continue
		}
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("line %d: %q is not a block", n, line)
		}
		stmts, err := strconv.Atoi(f[1])
		if err != nil || stmts < 0 {
			return nil, fmt.Errorf("line %d: %q has no count of statements", n, line)
		}
		count, err := strconv.ParseUint(f[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("line %d: %q has no count", n, line)
		}
		if _, _, ok := position(f[0]); !ok {
			return nil, fmt.Errorf("line %d: %q has no position", n, line)
		}
		b := block{f[0], stmts}
		p.ran[b] = p.ran[b] || count > 0
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errors.New("is empty")
	}
	return p, nil
}

// legName is the leg that a profile's file is of: `coverage-go.mod.out` is of `go.mod`.
func legName(file string) string {
	return strings.TrimSuffix(strings.TrimPrefix(filepath.Base(file), "coverage-"), ".out")
}

// load reads the profiles of the files and directories, by leg, and leaves out the file that the report's own profile is written to, and the legs that no glob of `legs` matches (if there is one).
func load(paths []string, skip string, legs []string) ([]*profile, error) {
	if skip != "" {
		abs, err := filepath.Abs(skip)
		if err != nil {
			return nil, err
		}
		skip = abs
	}
	var files []string
	for _, p := range paths {
		err := filepath.WalkDir(p, func(file string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if p != file && !strings.HasSuffix(file, ".out") {
				return nil
			}
			if abs, err := filepath.Abs(file); err != nil || abs == skip {
				return err
			}
			if len(legs) > 0 && !slices.ContainsFunc(legs, func(glob string) bool { ok, _ := path.Match(glob, legName(file)); return ok }) {
				return nil
			}
			files = append(files, file)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(files, func(a, b string) int { return cmp.Compare(legName(a), legName(b)) })
	var profiles []*profile
	for _, file := range files {
		if n := len(profiles); n > 0 && profiles[n-1].leg == legName(file) {
			return nil, fmt.Errorf("two profiles are of the leg %q", profiles[n-1].leg)
		}
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		p, err := parse(legName(file), f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		return nil, fmt.Errorf("no profile in %s", strings.Join(paths, ", "))
	}
	return profiles, nil
}

// moduleOf is the import path that all of the packages are under.
func moduleOf(profiles []*profile) string {
	var prefix []string
	first := true
	for _, p := range profiles {
		for b := range p.ran {
			elems := strings.Split(b.pkg(), "/")
			if first {
				prefix, first = elems, false
				continue
			}
			n := 0
			for n < len(prefix) && n < len(elems) && prefix[n] == elems[n] {
				n++
			}
			prefix = prefix[:n]
		}
	}
	return strings.Join(prefix, "/")
}

// A set is the legs that are put together, and for each block which of them build it and which of them ran it.
type set struct {
	legs   []*profile
	blocks map[block]*reach

	// what the comments in the sources say, if they were read
	sources bool
	excuses []excuse
	excused map[block]bool // the blocks that no leg ran, and a comment excuses
}

type reach struct {
	built []int // the legs, by index, that have the block in their build
	ran   []int // the ones among them that ran it
}

// similar says whether two profiles are cut alike: the blocks that a build for another architecture has of its own are a few in a hundred, and those that another version of Go cuts differently are most.
func similar(a, b *profile) bool {
	shared := 0
	for k := range a.ran {
		if _, ok := b.ran[k]; ok {
			shared++
		}
	}
	union := len(a.ran) + len(b.ran) - shared
	return union > 0 && shared*5 >= union*4
}

// together puts the profiles, which are in the order of their legs, into one set, or says which of them is cut differently from the first, which is a leg that was not built by the same version of Go.
func together(profiles []*profile) (*set, error) {
	s := &set{legs: profiles, blocks: map[block]*reach{}}
	for i, p := range profiles {
		if !similar(profiles[0], p) {
			return nil, fmt.Errorf("the blocks of %q are not those of %q: they were not built by the same version of Go", p.leg, profiles[0].leg)
		}
		for b, ran := range p.ran {
			r := s.blocks[b]
			if r == nil {
				r = &reach{}
				s.blocks[b] = r
			}
			r.built = append(r.built, i)
			if ran {
				r.ran = append(r.ran, i)
			}
		}
	}
	return s, nil
}

// writeProfile writes the blocks that some leg ran as run, and the rest as not, in the format that `go tool cover` reads.
func (s *set) writeProfile(w io.Writer) error {
	blocks := make([]block, 0, len(s.blocks))
	for b := range s.blocks {
		blocks = append(blocks, b)
	}
	slices.SortFunc(blocks, func(a, b block) int {
		fa, pa, _ := position(a.loc)
		fb, pb, _ := position(b.loc)
		return cmp.Or(cmp.Compare(fa, fb), slices.Compare(pa[:], pb[:]), cmp.Compare(a.stmts, b.stmts))
	})
	bw := bufio.NewWriter(w)
	fmt.Fprintln(bw, "mode: set")
	for _, b := range blocks {
		ran := 0
		if len(s.blocks[b].ran) > 0 {
			ran = 1
		}
		fmt.Fprintf(bw, "%s %d %d\n", b.loc, b.stmts, ran)
	}
	return bw.Flush()
}

// A tally is a count of statements that a build has, and of those that a run reached.
type tally struct{ built, ran int }

func (t tally) percent() float64 {
	if t.built == 0 {
		return 0
	}
	return 100 * float64(t.ran) / float64(t.built)
}

func tallyOf(m map[string]*tally, key string) *tally {
	t := m[key]
	if t == nil {
		t = &tally{}
		m[key] = t
	}
	return t
}

func (s *set) report(w io.Writer, module string, top int) {
	n := len(s.legs)
	var all tally
	legs := make([]tally, n)
	perLeg := make([]map[string]*tally, n)
	for i := range perLeg {
		perLeg[i] = map[string]*tally{}
	}
	together := map[string]*tally{}
	missed, excusedIn := map[string]int{}, map[string]int{} // by file: what no leg ran, and of it what a comment excuses
	onlyBuilt := make([]int, n)
	onlyRan := make([]int, n)
	for b, r := range s.blocks {
		pkg := b.pkg()
		pt := tallyOf(together, pkg)
		all.built += b.stmts
		pt.built += b.stmts
		if len(r.ran) > 0 {
			all.ran += b.stmts
			pt.ran += b.stmts
		} else if s.excused[b] {
			excusedIn[b.file()] += b.stmts
		} else {
			missed[b.file()] += b.stmts
		}
		for _, i := range r.built {
			legs[i].built += b.stmts
			tallyOf(perLeg[i], pkg).built += b.stmts
		}
		for _, i := range r.ran {
			legs[i].ran += b.stmts
			tallyOf(perLeg[i], pkg).ran += b.stmts
		}
		switch {
		case len(r.built) == 1:
			onlyBuilt[r.built[0]] += b.stmts
		case len(r.ran) == 1:
			onlyRan[r.ran[0]] += b.stmts
		}
	}

	names := make([]string, n)
	for i, p := range s.legs {
		names[i] = "`" + p.leg + "`"
	}
	fmt.Fprintf(w, "### %d %s: %s\n\n", n, plural(n, "leg", "legs"), strings.Join(names, ", "))
	lo, hi := 0, 0
	for i := range legs {
		if legs[i].percent() < legs[lo].percent() {
			lo = i
		}
		if legs[i].percent() > legs[hi].percent() {
			hi = i
		}
	}
	if n == 1 {
		fmt.Fprintf(w, "The leg reaches **%.2f%%** (%d of %d statements).\n\n", all.percent(), all.ran, all.built)
	} else {
		fmt.Fprintf(w, "Together they reach **%.2f%%** (%d of %d statements); one leg alone reaches %.2f%% (%s) to %.2f%% (%s).\n\n", all.percent(), all.ran, all.built, legs[lo].percent(), names[lo], legs[hi].percent(), names[hi])
	}

	fmt.Fprint(w, "| Package | Statements | Together | Best leg alone |\n|---|--:|--:|--:|\n")
	pkgs := make([]string, 0, len(together))
	for pkg := range together {
		pkgs = append(pkgs, pkg)
	}
	slices.Sort(pkgs)
	for _, pkg := range pkgs {
		best := 0.0
		for i := range perLeg {
			if t := perLeg[i][pkg]; t != nil {
				best = max(best, t.percent())
			}
		}
		fmt.Fprintf(w, "| `%s` | %d | %.2f%% | %.2f%% |\n", relative(pkg, module), together[pkg].built, together[pkg].percent(), best)
	}

	none := all.built - all.ran
	share := func(n int) float64 { return 100 * float64(n) / float64(max(all.built, 1)) }
	fmt.Fprintf(w, "\nStatements that no leg ran: %d (%.2f%%).", none, share(none))
	excused := 0
	for _, n := range excusedIn {
		excused += n
	}
	open := none - excused
	if s.sources && none > 0 {
		fmt.Fprintf(w, "  Excused by a `coverage exception` comment, which says why no test is to run them: %d.  Open: %d (%.2f%%).", excused, open, share(open))
	}
	if open > 0 {
		files := make([]string, 0, len(missed))
		for file := range missed {
			files = append(files, file)
		}
		slices.SortFunc(files, func(a, b string) int { return cmp.Or(cmp.Compare(missed[b], missed[a]), cmp.Compare(a, b)) })
		if s.sources {
			fmt.Fprint(w, "  The files with the most that are open:\n\n| File | Open | Excused |\n|---|--:|--:|\n")
		} else {
			fmt.Fprint(w, "  The files with the most:\n\n| File | Statements |\n|---|--:|\n")
		}
		listed := 0
		for _, file := range files[:min(top, len(files))] {
			if s.sources {
				fmt.Fprintf(w, "| `%s` | %d | %d |\n", relative(file, module), missed[file], excusedIn[file])
			} else {
				fmt.Fprintf(w, "| `%s` | %d |\n", relative(file, module), missed[file])
			}
			listed += missed[file]
		}
		if rest := open - listed; rest > 0 {
			fmt.Fprintf(w, "\nand %d more in %d other files.", rest, len(files)-min(top, len(files)))
		}
	}
	fmt.Fprint(w, "\n\n")
	if s.sources {
		s.reportExcuses(w, module)
	}

	if n == 1 {
		return
	}
	var rows []string
	for i, p := range s.legs {
		if onlyBuilt[i] > 0 || onlyRan[i] > 0 {
			rows = append(rows, fmt.Sprintf("| `%s` | %d | %d |\n", p.leg, onlyBuilt[i], onlyRan[i]))
		}
	}
	if len(rows) > 0 {
		fmt.Fprint(w, "Where a leg stands alone, so that coverage goes with it if it is lost: it is the only one that builds the statements (a file for its architecture), or one of several that build them and the only one that ran them.\n\n| Leg | Only it builds | Only it ran |\n|---|--:|--:|\n")
		for _, row := range rows {
			fmt.Fprint(w, row)
		}
		fmt.Fprintln(w)
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// relative is a path of the module without the module's, and "." for the module's own.
func relative(p, module string) string {
	if p == module {
		return "."
	}
	return strings.TrimPrefix(p, module+"/")
}
