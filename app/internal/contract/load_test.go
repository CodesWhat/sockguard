package contract_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// repo is the repository root, as seen from this package.
var repo = filepath.Join("..", "..", "..")

// selfSuffix is this package. It names the things it checks, so it isn't scanned.
const selfSuffix = "/app/internal/contract"

type sourcePackage struct {
	path    string
	types   *types.Package
	files   []*ast.File
	ignored []string // files the linux build leaves out
}

type module struct {
	fset     *token.FileSet
	info     *types.Info
	packages []*sourcePackage
}

type importerFunc func(string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

func newTypesInfo() *types.Info {
	return &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
}

// loadModule type-checks every non-test package under app from source, against
// the compiler's export data for everything outside the module. It reads the
// linux build, which is what the images and the release binaries run.
var loadModule = sync.OnceValues(func() (*module, error) {
	// The test cache doesn't see what go list reads. Reading every directory
	// makes a new file or package invalidate a cached pass.
	if err := filepath.WalkDir(filepath.Join(repo, "app"), func(_ string, _ fs.DirEntry, err error) error {
		return err
	}); err != nil {
		return nil, err
	}
	list := exec.Command("go", "list", "-deps", "-export",
		"-json=ImportPath,Dir,Export,GoFiles,IgnoredGoFiles,Module", "./app/...")
	list.Dir = repo
	list.Env = append(os.Environ(), "GOOS=linux")
	var stderr bytes.Buffer
	list.Stderr = &stderr
	out, err := list.Output()
	if err != nil {
		return nil, errors.New("go list: " + err.Error() + "\n" + stderr.String())
	}

	m := &module{
		fset: token.NewFileSet(),
		info: newTypesInfo(),
	}
	exports := map[string]string{}
	local := map[string]*types.Package{}
	external := importer.ForCompiler(m.fset, "gc", func(path string) (io.ReadCloser, error) {
		return os.Open(exports[path])
	})
	config := types.Config{Importer: importerFunc(func(path string) (*types.Package, error) {
		if pkg, ok := local[path]; ok {
			return pkg, nil
		}
		return external.Import(path)
	})}

	// go list -deps prints a package after everything it imports.
	for decoder := json.NewDecoder(bytes.NewReader(out)); ; {
		var p struct {
			ImportPath, Dir, Export string
			GoFiles, IgnoredGoFiles []string
			Module                  *struct{ Main bool }
		}
		if err := decoder.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		if p.Module == nil || !p.Module.Main {
			exports[p.ImportPath] = p.Export
			continue
		}
		source := &sourcePackage{path: p.ImportPath}
		for _, name := range p.GoFiles {
			file, err := parser.ParseFile(m.fset, filepath.Join(p.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			source.files = append(source.files, file)
		}
		for _, name := range p.IgnoredGoFiles {
			if !strings.HasSuffix(name, "_test.go") {
				source.ignored = append(source.ignored, filepath.Join(p.Dir, name))
			}
		}
		pkg, err := config.Check(p.ImportPath, m.fset, source.files, m.info)
		if err != nil {
			return nil, err
		}
		source.types = pkg
		local[p.ImportPath] = pkg
		if !strings.HasSuffix(p.ImportPath, selfSuffix) {
			m.packages = append(m.packages, source)
		}
	}
	if len(m.packages) < 20 {
		return nil, errors.New("go list found too few packages under app")
	}
	return m, nil
})

func load(t *testing.T) *module {
	t.Helper()
	m, err := loadModule()
	if err != nil {
		t.Fatal(err)
	}
	return m
}
