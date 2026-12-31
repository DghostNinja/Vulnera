package sca

import (
	"vulnera/internal/fileutil"
)

// ListDependencies parses all manifest and lockfiles under root and returns
// the declared dependencies. It performs no network calls and is used for SBOM
// generation and dependency inventory views.
func ListDependencies(root string, opts Options) ([]Dependency, error) {
	files, _, err := fileutil.Walk(root, fileutil.Options{
		Excludes: opts.Excludes, MaxFileBytes: opts.MaxFileBytes, IncludeTests: opts.IncludeTests,
	})
	if err != nil {
		return nil, err
	}
	deps, _ := parseManifests(files)
	return deps, nil
}
