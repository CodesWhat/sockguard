package route

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed known_api_routes.json
var catalogJSON []byte

// CatalogRoute is one row of the generated route catalog: a method and a path
// template in the catalog's own spelling ({id} and {name} for one parameter,
// {name:.*} where upstream registers a slash-permissive one).
type CatalogRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

var loadCatalog = sync.OnceValues(func() ([]CatalogRoute, error) {
	var doc struct {
		Routes []CatalogRoute `json:"routes"`
	}
	if err := json.Unmarshal(catalogJSON, &doc); err != nil {
		return nil, fmt.Errorf("decode route catalog: %w", err)
	}
	return doc.Routes, nil
})

// Catalog returns the route catalog embedded from known_api_routes.json, which
// scripts/update-route-catalog.py regenerates from the pinned Engine and
// Podman revisions. It lists every route sockguard knows, including the
// BuildKit and containerd gRPC methods. The table in this package has one row
// per catalog row, modulo the alias list in aliases_test.go.
//
// The returned slice is a copy.
func Catalog() ([]CatalogRoute, error) {
	routes, err := loadCatalog()
	if err != nil {
		return nil, err
	}
	return append([]CatalogRoute(nil), routes...), nil
}
