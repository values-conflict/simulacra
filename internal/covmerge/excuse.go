package main

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// excuseMarker is what a comment says to be an excuse: `if err != nil { // coverage exception: the kernel is out of descriptors`.  The statements that no test runs are, for the most part, the ones that run when a call that has no reason to fail fails, and a comment on the line says so.
const excuseMarker = "coverage exception"

// timingMarker is what a comment says to be an excuse for code that runs only when tasks race, so that an ordinary run reaches it by chance now and then: `default: // coverage exception (timing): a signal reaches the task before its first trap`.  Whether a leg ran such a statement says nothing about the comment, so it is never listed as out of date for that; it is one for code that no test is to arrange, and the runs that reach it are the ones that were lucky.  It is for the statements that a run has been seen to reach, and not for every one that a race could: the job's list says which one has, and the marker goes on it.
const timingMarker = excuseMarker + " (timing)"

// An excuse is one such comment, and the block that it is about, if the profiles have one.
type excuse struct {
	file string // as the profiles name it
	line int
	blk  block
	held bool // whether blk is the block that the comment is about

	timing bool // the comment is a timingMarker
}

// moduleAt is the module that the go.mod of the directory names.
func moduleAt(dir string) (string, error) {
	text, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(text), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return strings.Trim(f[0], `"`), nil
			}
		}
	}
	return "", fmt.Errorf("%s/go.mod names no module", dir)
}

// placed is a block with where it is, as numbers.
type placed struct {
	blk block
	pos [4]int // the line and column that it starts at, and ends before
}

func before(l1, c1, l2, c2 int) bool { return l1 < l2 || l1 == l2 && c1 < c2 }

// innermost is the block that holds the position, or if blocks lie in blocks (a function literal), the one that starts last.
func innermost(blocks []placed, at token.Position) (block, bool) {
	var best placed
	found := false
	for _, p := range blocks {
		if !before(at.Line, at.Column, p.pos[0], p.pos[1]) && before(at.Line, at.Column, p.pos[2], p.pos[3]) && (!found || before(best.pos[0], best.pos[1], p.pos[0], p.pos[1])) {
			best, found = p, true
		}
	}
	return best.blk, found
}

// anchor is where the code is that a comment is about.  A comment that follows an opening brace or the colon of a case is about the first statement of what the line opens (the last of them, if it opens several), which is where the block of the profile starts; one that follows a statement is about that statement, which a block holds.  What a line opens may have no statement (a case that does nothing), which the profile counts as none: that is empty, and the comment is not out of date for it.
func anchor(fset *token.FileSet, f *ast.File, c *ast.Comment) (pos token.Pos, found, empty bool) {
	at := fset.Position(c.Slash)
	var opened, ended token.Pos
	openedCol, endedCol, empty := 0, 0, false
	opens := func(open token.Pos, body []ast.Stmt) {
		if p := fset.Position(open); p.Line == at.Line && p.Column < at.Column && p.Column > openedCol {
			openedCol, opened, empty = p.Column, token.NoPos, len(body) == 0
			if !empty {
				opened = body[0].Pos()
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil || fset.Position(n.Pos()).Line > at.Line || fset.Position(n.End()).Line < at.Line {
			return false
		}
		switch n := n.(type) {
		case *ast.BlockStmt:
			opens(n.Lbrace, n.List)
		case *ast.CaseClause:
			opens(n.Colon, n.Body)
		case *ast.CommClause:
			opens(n.Colon, n.Body)
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.LabeledStmt:
			// what holds blocks is not itself a statement that one holds
		case ast.Stmt:
			if end := fset.Position(n.End()); end.Line == at.Line && end.Column <= at.Column && end.Column > endedCol {
				endedCol, ended = end.Column, n.Pos()
			}
		}
		return true
	})
	switch {
	case openedCol > 0:
		return opened, !empty, empty
	case endedCol > 0:
		return ended, true, false
	}
	return token.NoPos, false, false
}

// excuse finds the comments of the sources that excuse a block, in the files that the legs have blocks of, which are read from the module whose root is src.  A comment on a line of its own is prose, and not an excuse.
func (s *set) excuse(src, module string) error {
	byFile := map[string][]placed{}
	for b := range s.blocks {
		file, pos, _ := position(b.loc)
		byFile[file] = append(byFile[file], placed{b, pos})
	}
	files := make([]string, 0, len(byFile))
	for file := range byFile {
		files = append(files, file)
	}
	slices.Sort(files)
	s.sources = true
	s.excused = map[block]bool{}
	for _, file := range files {
		rel, ok := strings.CutPrefix(file, module+"/")
		if !ok {
			return fmt.Errorf("%s is not a file of the module %s", file, module)
		}
		text, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if !bytes.Contains(text, []byte(excuseMarker)) {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, rel, text, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, group := range f.Comments {
			for _, c := range group.List {
				at := fset.Position(c.Slash)
				if !strings.Contains(c.Text, excuseMarker) || len(bytes.TrimSpace(text[at.Offset-at.Column+1:at.Offset])) == 0 {
					continue
				}
				pos, found, empty := anchor(fset, f, c)
				if empty {
					continue
				}
				e := excuse{file: file, line: at.Line, timing: strings.Contains(c.Text, timingMarker)}
				if found {
					e.blk, e.held = innermost(byFile[file], fset.Position(pos))
				}
				s.excuses = append(s.excuses, e)
				if e.held && len(s.blocks[e.blk].ran) == 0 {
					s.excused[e.blk] = true
				}
			}
		}
	}
	slices.SortFunc(s.excuses, func(a, b excuse) int { return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.line, b.line)) })
	return nil
}

// outOfDate is the excuses that are of no use: the comment is on code that a leg ran, so that it can go (unless it is a timing excuse, whose code runs in some runs and not in others), or on none that the profiles have, so that it is not where the code is.
func (s *set) outOfDate() (stale, unheld []excuse) {
	for _, e := range s.excuses {
		switch {
		case !e.held:
			unheld = append(unheld, e)
		case len(s.blocks[e.blk].ran) > 0 && !e.timing:
			stale = append(stale, e)
		}
	}
	return stale, unheld
}

// reportExcuses lists the excuses that are out of date.
func (s *set) reportExcuses(w io.Writer, module string) {
	stale, unheld := s.outOfDate()
	if len(stale) > 0 {
		fmt.Fprint(w, "These comments excuse statements that a leg ran, so the excuse can go:\n\n| Comment | Ran on |\n|---|---|\n")
		for _, e := range stale {
			var legs []string
			for _, i := range s.blocks[e.blk].ran {
				legs = append(legs, "`"+s.legs[i].leg+"`")
			}
			fmt.Fprintf(w, "| `%s:%d` | %s |\n", relative(e.file, module), e.line, strings.Join(legs, ", "))
		}
		fmt.Fprintln(w)
	}
	if len(unheld) > 0 {
		fmt.Fprint(w, "These comments are on no statement that a leg builds, so they excuse nothing:\n\n")
		for _, e := range unheld {
			fmt.Fprintf(w, "- `%s:%d`\n", relative(e.file, module), e.line)
		}
		fmt.Fprintln(w)
	}
}
