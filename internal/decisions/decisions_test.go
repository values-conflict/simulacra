// Package decisions holds the check that who may do what is decided in the places that decide it.  A credential compared with 0 is a power given to root, and a test that is written where it is wanted is a power given to root by a rule of its own: the write side of the filesystem, and the identity calls, are where such bypasses would multiply, so each is a call of Privileged on the credentials (pkg/vfs/meta.go, pkg/simulation/creds.go), or inside the rules of the setuid family, and anywhere else this test fails.
package decisions

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// credential names a field or method that holds who the caller is.
var credential = map[string]bool{
	"EUID": true, "RUID": true, "SUID": true, "FsUID": true, "EGID": true, "RGID": true, "SGID": true, "FsGID": true,
	"VirtualEUID": true, "VirtualRUID": true, "VirtualSUID": true, "VirtualFsUID": true,
	"VirtualEGID": true, "VirtualRGID": true, "VirtualSGID": true, "VirtualFsGID": true,
}

// decides are the functions that may compare a credential with 0, by file.
var decides = map[string][]string{
	"pkg/vfs/meta.go":         {"Privileged"},
	"pkg/simulation/creds.go": {"Privileged", "Setuid", "Setgid", "Setreuid", "Setregid", "Setresuid", "Setresgid", "Setfsuid", "Setfsgid", "Setgroups"},
}

func TestAPrivilegeIsDecidedWhereItIsDecided(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "pkg"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			allowed := false
			for _, name := range decides[rel] {
				allowed = allowed || fn.Name.Name == name
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if b, ok := n.(*ast.BinaryExpr); ok && (b.Op == token.EQL || b.Op == token.NEQ) && !allowed && (comparesCredentialWithZero(b.X, b.Y) || comparesCredentialWithZero(b.Y, b.X)) {
					t.Errorf("%s: %s compares a credential with 0: ask what the credentials may do (vfs.Creds.Privileged, simulation.Credentials.Privileged), or put the rule in pkg/simulation/creds.go", fset.Position(b.Pos()), fn.Name.Name)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// comparesCredentialWithZero is whether x names a credential and y is the number 0.
func comparesCredentialWithZero(x, y ast.Expr) bool {
	lit, ok := y.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT || lit.Value != "0" {
		return false
	}
	if call, ok := x.(*ast.CallExpr); ok {
		x = call.Fun
	}
	sel, ok := x.(*ast.SelectorExpr)
	return ok && credential[sel.Sel.Name]
}
