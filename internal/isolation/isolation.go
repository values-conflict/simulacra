// Package isolation reads the `// ISOLATION:` comments of the code, each of which sits next to a place that uses a resource of the host and says which invariant it was checked against and why it is safe, and writes the index of them that ISOLATION.md is.  The index is derived from the code, so it cannot drift from it; a comment that says too little, or cites an invariant that DESIGN.md does not have, is an error of the generation, so that it is a lint.
package isolation

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Rules are the two invariants that are not entries of the audit in the section of DESIGN.md that names them, and that most comments cite.
var Rules = []string{"the isolation invariant", "the supervisor file access rule"}

// sectionStart and sectionEnd bound the section of DESIGN.md whose bold entries are the invariants a comment can cite.
const (
	sectionStart = "### The Isolation Invariant"
	sectionEnd   = "### Progressive enhancement security model"
)

var bold = regexp.MustCompile(`\*\*(.+?)\*\*`)

// References are the names a comment may cite: the two rules, and the bold name of each entry of the audit lists in design (a document in the form of DESIGN.md), without the code marks around a path.
func References(design []byte) ([]string, error) {
	text := string(design)
	start := strings.Index(text, sectionStart)
	if start < 0 {
		return nil, fmt.Errorf("no section %q in the design", sectionStart)
	}
	text = text[start:]
	if end := strings.Index(text, sectionEnd); end >= 0 {
		text = text[:end]
	}
	refs := slices.Clone(Rules)
	for line := range strings.Lines(text) {
		item, ok := strings.CutPrefix(line, "- ")
		if !ok {
			continue
		}
		for _, m := range bold.FindAllStringSubmatch(item, -1) {
			name := strings.NewReplacer("`", "").Replace(m[1])
			name = strings.TrimSpace(strings.TrimSuffix(name, ":"))
			if name != "" && !strings.HasPrefix(name, "This isolation gap") {
				refs = append(refs, name)
			}
		}
	}
	if len(refs) == len(Rules) {
		return nil, fmt.Errorf("the section %q has no audit entries", sectionStart)
	}
	return refs, nil
}

// Entry is one `// ISOLATION:` comment.
type Entry struct {
	File     string // slash-separated, relative to the root that was scanned
	Func     string // the function the comment is in, or the next one after it, or "" for neither
	What     string // what it uses
	Cited    string // what the comment says it was checked against, as written
	Ref      string // which reference that is
	Safe     string // why it is safe
	position token.Position
}

// Scan reads every Go file under root, except those of tests and of directories that are hidden or hold vendored code, and returns the entries of the `// ISOLATION:` comments in them, by file and position, and an error for each comment that is not well formed: it must say what it uses, cite one of refs after "Checked against:" (to which the text after " -- " is a comment of its own), and say why it is safe after "Safe because:".
func Scan(root string, refs []string) ([]Entry, []error) {
	var entries []Entry
	var problems []error
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, []error{err}
	}
	sort.Strings(files)
	for _, path := range files {
		rel, _ := filepath.Rel(root, path)
		e, p := scanFile(path, filepath.ToSlash(rel), refs)
		entries = append(entries, e...)
		problems = append(problems, p...)
	}
	return entries, problems
}

func scanFile(path, rel string, refs []string) ([]Entry, []error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return nil, []error{err}
	}
	var entries []Entry
	var problems []error
	for _, group := range f.Comments {
		lines := commentLines(group)
		first := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "ISOLATION:") })
		if first < 0 {
			continue
		}
		pos := fset.Position(group.Pos())
		fields, err := parseFields(lines[first:])
		if err == nil {
			err = checkFields(fields, refs)
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("%s:%d: %w", rel, pos.Line, err))
			continue
		}
		entries = append(entries, Entry{File: rel, Func: enclosing(f, group.Pos()), What: fields["ISOLATION"], Cited: fields["Checked against"], Ref: reference(fields["Checked against"], refs), Safe: fields["Safe because"], position: pos})
	}
	return entries, problems
}

// commentLines are the lines of a comment group with their markers off.
func commentLines(g *ast.CommentGroup) []string {
	var lines []string
	for _, c := range g.List {
		for line := range strings.Lines(c.Text) {
			line = strings.TrimRight(line, "\r\n")
			line = strings.TrimPrefix(line, "//")
			line = strings.TrimSuffix(strings.TrimPrefix(line, "/*"), "*/")
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return lines
}

// the fields of a comment, in the order they come
var fieldNames = []string{"ISOLATION", "Checked against", "Safe because"}

// parseFields reads the fields from lines, the first of which starts the first; a line that starts no field continues the one before it.
func parseFields(lines []string) (map[string]string, error) {
	fields := map[string]string{}
	current := ""
	for _, line := range lines {
		started := false
		for _, name := range fieldNames {
			if rest, ok := strings.CutPrefix(line, name+":"); ok {
				if _, dup := fields[name]; dup {
					return nil, fmt.Errorf("%q twice", name+":")
				}
				current, started = name, true
				fields[name] = strings.TrimSpace(rest)
				break
			}
		}
		if !started && current != "" && line != "" {
			fields[current] = strings.TrimSpace(fields[current] + " " + line)
		}
	}
	return fields, nil
}

func checkFields(fields map[string]string, refs []string) error {
	for _, name := range fieldNames {
		if fields[name] == "" {
			return fmt.Errorf("an ISOLATION comment must have %q, and something after it", name+":")
		}
	}
	if reference(fields["Checked against"], refs) == "" {
		return fmt.Errorf("%q is not an invariant of DESIGN.md's Isolation Invariant section (one of: %s)", fields["Checked against"], strings.Join(refs, "; "))
	}
	return nil
}

// reference is which of refs the text cites, which it starts with (leaving out quotation marks, and case), the longest if several: "" for none.
func reference(cited string, refs []string) string {
	cited = strings.ToLower(strings.TrimLeft(cited, `"'`+"`"))
	best := ""
	for _, ref := range refs {
		if strings.HasPrefix(cited, strings.ToLower(ref)) && len(ref) > len(best) {
			best = ref
		}
	}
	return best
}

// enclosing is the function that holds the position, or the one that comes next after it (a comment sits above the code it is about).
func enclosing(f *ast.File, pos token.Pos) string {
	var next *ast.FuncDecl
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Pos() <= pos && pos <= fn.End() {
			return funcName(fn)
		}
		if fn.Pos() > pos && next == nil {
			next = fn
		}
	}
	if next != nil {
		return funcName(next)
	}
	return ""
}

func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	for {
		switch t := recv.(type) {
		case *ast.StarExpr:
			recv = t.X
		case *ast.IndexExpr: // a type with a parameter
			recv = t.X
		case *ast.IndexListExpr:
			recv = t.X
		case *ast.Ident:
			return t.Name + "." + fn.Name.Name
		default: // coverage exception: no other form is the receiver of a method that parses
			return fn.Name.Name
		}
	}
}

// Render is ISOLATION.md for the entries: the places grouped by the invariant they cite, by file, and by function, which are the same wherever a line moves to.
func Render(entries []Entry) []byte {
	var b bytes.Buffer
	b.WriteString("# Isolation\n\n")
	b.WriteString("Every place where the supervisor uses a resource of the host that guests share, or that a guest's choice could reach, carries an `// ISOLATION:` comment next to it, which says what it uses, which invariant of [DESIGN.md](DESIGN.md)'s \"The Isolation Invariant\" it was checked against, and why it is safe.  This file is generated from those comments by `go generate` (`gen_isolation.go`): do not edit it, change the comment.  A comment that is missing a part, or cites an invariant that DESIGN.md does not have, makes the generation fail.\n\n")
	fmt.Fprintf(&b, "%d places.\n", len(entries))
	byRef := map[string][]Entry{}
	for _, e := range entries {
		byRef[e.Ref] = append(byRef[e.Ref], e)
	}
	refs := make([]string, 0, len(byRef))
	for ref := range byRef {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		group := byRef[ref]
		sort.SliceStable(group, func(i, j int) bool {
			a, c := group[i], group[j]
			if a.File != c.File {
				return a.File < c.File
			}
			if a.Func != c.Func {
				return a.Func < c.Func
			}
			return a.position.Line < c.position.Line
		})
		fmt.Fprintf(&b, "\n## %s\n", ref)
		for _, e := range group {
			where := "`" + e.File + "`"
			if e.Func != "" {
				where += ", `" + e.Func + "`"
			}
			fmt.Fprintf(&b, "\n- %s: %s\n", where, e.What)
			if detail := detail(e.Cited, ref); detail != "" {
				fmt.Fprintf(&b, "  - Checked: %s\n", detail)
			}
			fmt.Fprintf(&b, "  - Safe because: %s\n", e.Safe)
		}
	}
	return b.Bytes()
}

// detail is what a comment says after the invariant it cites: the text after " -- ", or after the name itself.
func detail(cited, ref string) string {
	if _, after, ok := strings.Cut(cited, " -- "); ok {
		return strings.TrimSpace(after)
	}
	rest := strings.TrimLeft(cited, `"'`+"`")
	if len(rest) >= len(ref) {
		rest = rest[len(ref):]
	}
	return strings.Trim(strings.TrimSpace(rest), `"'.`+"`")
}
