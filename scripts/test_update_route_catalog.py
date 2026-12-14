import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "update-route-catalog.py"
spec = importlib.util.spec_from_file_location("update_route_catalog", SCRIPT)
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)

PLAIN = '''
func (s *APIServer) registerX(r *mux.Router) error {
	// swagger:operation GET /ignored
	r.Handle(VersionedPath("/things"), s.APIHandler(a.List)).Methods(http.MethodGet)
	r.Handle("/things", s.APIHandler(a.List)).Methods(http.MethodGet)
	r.Handle(VersionedPath("/plugins"), s.APIHandler(compat.UnsupportedHandler))
	return nil
}
'''

HANDLEFUNC = '''
	r.HandleFunc(VersionedPath("/libpod/autoupdate"), s.APIHandler(libpod.AutoUpdate)).Methods(http.MethodPost)
	r.HandleFunc("/containers/{name}/archive", s.APIHandler(compat.Archive)).Methods(http.MethodGet, http.MethodPut, http.MethodHead)
'''

SUBROUTER = '''
	v3 := r.PathPrefix("/v{version:[0-3][0-9A-Za-z.-]*}/libpod/manifests").Subrouter()
	v4 := r.PathPrefix("/v{version:[4-9][0-9A-Za-z.-]*}/libpod/manifests").Subrouter()
	v3.Handle("/create", s.APIHandler(libpod.ManifestCreate)).Methods(http.MethodPost)
	v4.Handle("/{name:.*}", s.APIHandler(libpod.ManifestModify)).Methods(http.MethodPut)
	v4.HandleFunc("/{name:.*}/json", s.APIHandler(libpod.ManifestInspect)).Methods(http.MethodGet)
'''

STUBS = '''
	r.PathPrefix("/v{version:[0-9.]+}/configs/").HandlerFunc(noSwarm)
	r.PathPrefix("/configs/").HandlerFunc(noSwarm)
'''


class ParsePodmanRegister(unittest.TestCase):
    def test_plain_handle_skips_unsupported_and_comments(self):
        self.assertEqual(catalog.parse_podman_register(PLAIN, "x.go"), {("GET", "/things")})

    def test_handlefunc_and_multiple_methods(self):
        self.assertEqual(
            catalog.parse_podman_register(HANDLEFUNC, "x.go"),
            {("POST", "/libpod/autoupdate"), ("GET", "/containers/{name}/archive"), ("PUT", "/containers/{name}/archive"), ("HEAD", "/containers/{name}/archive")},
        )

    def test_subrouter_prefix_is_prepended_without_version(self):
        self.assertEqual(
            catalog.parse_podman_register(SUBROUTER, "x.go"),
            {("POST", "/libpod/manifests/create"), ("PUT", "/libpod/manifests/{name:.*}"), ("GET", "/libpod/manifests/{name:.*}/json")},
        )

    def test_catch_all_prefix_stubs_are_not_routes(self):
        self.assertEqual(catalog.parse_podman_register(STUBS, "x.go"), set())

    def test_prefix_handler_other_than_noswarm_fails(self):
        source = '\tr.PathPrefix("/libpod/new/").HandlerFunc(serveNew)\n'
        with self.assertRaisesRegex(ValueError, "subrouter format changed"):
            catalog.parse_podman_register(source, "x.go")

    def test_unknown_router_variable_fails(self):
        with self.assertRaises(ValueError):
            catalog.parse_podman_register('\tv9.Handle("/x", h).Methods(http.MethodGet)\n', "x.go")

    def test_unparsed_registration_style_fails_the_count_check(self):
        # Methods on the next line is a style the extractor does not parse.
        source = '\tr.Handle("/x", h).\n\t\tMethods(http.MethodGet)\n'
        with self.assertRaisesRegex(ValueError, "registration format changed"):
            catalog.parse_podman_register(source, "x.go")

    def test_spaced_handle_call_is_parsed(self):
        self.assertEqual(catalog.parse_podman_register('\tr.Handle ("/x", h).Methods(http.MethodGet)\n', "x.go"), {("GET", "/x")})

    def test_unparsed_subrouter_declaration_fails(self):
        source = '\tv5 := r.PathPrefix("/libpod/x").Methods(http.MethodGet).Subrouter()\n'
        with self.assertRaisesRegex(ValueError, "subrouter format changed"):
            catalog.parse_podman_register(source, "x.go")

    def test_chained_subrouter_registration_fails(self):
        source = '\tr.PathPrefix("/libpod/x").Subrouter().Handle("/y", h).Methods(http.MethodGet)\n'
        with self.assertRaises(ValueError):
            catalog.parse_podman_register(source, "x.go")


MOBY = '''
func (r *containerRouter) initRoutes() {
	r.routes = []router.Route{
		// router.NewGetRoute("/commented", h),
		router.NewHeadRoute("/containers/{name:.*}/archive", c.headContainersArchive),
		router.NewGetRoute("/containers/{name:.*}/json", c.getContainersByName),
		router.NewDeleteRoute("/containers/{name}/checkpoints/{checkpoint}", c.del, router.Experimental),
		router.NewGetRoute("/networks/{id:.+}", n.getNetwork),
		router.NewPostRoute(
			"/networks/prune", n.postNetworkPrune, router.WithMinimumAPIVersion("1.25")),
		router.NewOptionsRoute("/{anyroute:.*}", optionsHandler),
	}
}
'''


class ParseMobyRouter(unittest.TestCase):
    def test_grammar_is_kept_exactly_as_registered(self):
        self.assertEqual(
            catalog.parse_moby_router(MOBY, "container.go"),
            {
                ("HEAD", "/containers/{name:.*}/archive"),
                ("GET", "/containers/{name:.*}/json"),
                ("DELETE", "/containers/{name}/checkpoints/{checkpoint}"),
                ("GET", "/networks/{id:.+}"),
                ("POST", "/networks/prune"),
                ("OPTIONS", "/{anyroute:.*}"),
            },
        )

    def test_unparsed_route_constructor_fails(self):
        source = '\trouter.NewGetRoute(pathConst, h)\n'
        with self.assertRaisesRegex(ValueError, "registration format changed"):
            catalog.parse_moby_router(source, "x.go")

    def test_spaced_route_constructor_is_not_skipped(self):
        for source in ['\trouter.NewGetRoute (pathConst, h)\n', '\trouter.NewGetRoute\n\t(pathConst, h)\n']:
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "registration format changed"):
                catalog.parse_moby_router(source, "x.go")
        self.assertEqual(catalog.parse_moby_router('\trouter.NewGetRoute ("/x", h)\n', "x.go"), {("GET", "/x")})

    def test_unknown_constructor_fails(self):
        with self.assertRaises(ValueError):
            catalog.parse_moby_router('\trouter.NewRoute("/x", h)\n', "x.go")

    def test_router_paths_walk_nested_non_test_files(self):
        tree = [
            {"type": "blob", "path": "daemon/server/router/container/container.go"},
            {"type": "blob", "path": "daemon/server/router/container/container_test.go"},
            {"type": "blob", "path": "daemon/server/router/local.go"},
            {"type": "blob", "path": "daemon/server/router/container/sub/x.go"},
            {"type": "tree", "path": "daemon/server/router/image"},
            {"type": "blob", "path": "api/server/router/image/image.go"},
        ]
        self.assertEqual(
            catalog.moby_router_paths(tree),
            ["daemon/server/router/container/container.go", "daemon/server/router/container/sub/x.go", "daemon/server/router/local.go"],
        )

    def test_patch_constructor(self):
        self.assertEqual(catalog.parse_moby_router('\trouter.NewPatchRoute("/x/{id}", h),\n', "x.go"), {("PATCH", "/x/{id}")})

    def test_aliased_and_missing_receivers(self):
        source = '\thttprouter.NewPostRoute("/a", h),\n\trt.NewPutRoute("/b", h),\n\tNewGetRoute("/c", h),\n'
        self.assertEqual(catalog.parse_moby_router(source, "x.go"), {("POST", "/a"), ("PUT", "/b"), ("GET", "/c")})

    def test_unknown_method_word_fails(self):
        with self.assertRaisesRegex(ValueError, "unknown route constructor NewTraceRoute at x.go:1"):
            catalog.parse_moby_router('\trouter.NewTraceRoute("/x", h)\n', "x.go")

    def test_concatenated_path_fails_with_location(self):
        source = '\n\trouter.NewPostRoute("/containers/{name:.*}/"+action, h)\n'
        with self.assertRaisesRegex(ValueError, "x.go:2"):
            catalog.parse_moby_router(source, "x.go")

    def test_non_literal_paths_fail(self):
        for arg in ["`/raw`, h", 'fmt.Sprintf("/x/%s", a), h', "pathVar, h", '"/x" + suffix, h']:
            with self.subTest(arg=arg), self.assertRaises(ValueError):
                catalog.parse_moby_router(f"\trouter.NewGetRoute({arg})\n", "x.go")

    def test_path_may_close_with_paren(self):
        self.assertEqual(catalog.parse_moby_router('\trouter.NewGetRoute("/x")\n', "x.go"), {("GET", "/x")})

    def test_comments_are_ignored(self):
        source = (
            '\t/* router.NewGetRoute(broken + path, h)\n\t   router.NewPostRoute("/gone", h) */\n'
            '\trouter.NewGetRoute("/kept", h), // router.NewPostRoute(oops, h)\n'
        )
        self.assertEqual(catalog.parse_moby_router(source, "x.go"), {("GET", "/kept")})

    def test_double_slash_inside_a_string_is_not_a_comment(self):
        source = '\trouter.NewGetRoute("/x//y", h), // trailing\n\trouter.NewPostRoute("/z", h)\n'
        self.assertEqual(catalog.parse_moby_router(source, "x.go"), {("GET", "/x//y"), ("POST", "/z")})

    def test_framework_file_defining_constructors_is_skipped(self):
        source = 'func NewGetRoute(path string) Route {\n\treturn NewRoute(http.MethodGet, path)\n}\n'
        self.assertEqual(catalog.parse_moby_router(source, "daemon/server/router/local.go"), set())
        with self.assertRaises(ValueError):
            catalog.parse_moby_router(source, "daemon/server/router/other.go")


class EngineGuard(unittest.TestCase):
    ROUTES = {("POST", "/containers/create"), ("POST", "/build")}

    def test_complete_extraction_passes(self):
        catalog.check_engine_routes(self.ROUTES, {"container", "build"}, 2, {"container", "build"}, self.ROUTES)

    def test_missing_package_fails(self):
        with self.assertRaisesRegex(ValueError, "no routes: build"):
            catalog.check_engine_routes(self.ROUTES, {"container"}, 2, {"container", "build"}, self.ROUTES)

    def test_missing_sample_route_fails(self):
        with self.assertRaisesRegex(ValueError, "missing core routes"):
            catalog.check_engine_routes({("POST", "/build")}, {"build"}, 1, {"build"}, self.ROUTES)

    def test_too_few_routes_fails(self):
        with self.assertRaisesRegex(ValueError, "expected at least 3"):
            catalog.check_engine_routes(self.ROUTES, {"container", "build"}, 3, set(), set())

    def test_pinned_defaults_require_every_core_sample(self):
        for needle in ["/containers/create", "/exec/{name:.*}/start", "/images/create", "/volumes/create", "/networks/create", "/build", "/swarm/init", "/plugins/pull", "/session", "/grpc"]:
            self.assertIn(("POST", needle), catalog.MOBY_REQUIRED_ROUTES)
        with self.assertRaises(ValueError):
            catalog.check_engine_routes(set(), set())

    def test_package_name_from_path(self):
        self.assertEqual(catalog.moby_package("daemon/server/router/swarm/cluster.go"), "swarm")
        self.assertEqual(catalog.moby_package("daemon/server/router/local.go"), "")


class Render(unittest.TestCase):
    def test_output_is_sorted_and_stable(self):
        routes = {("POST", "/b"), ("GET", "/b"), ("GET", "/a")}
        first = catalog.render(routes, "u")
        self.assertEqual(first, catalog.render(set(reversed(sorted(routes))), "u"))
        self.assertLess(first.index('"/a"'), first.index('"/b"'))
        self.assertTrue(first.endswith("\n"))

    def test_podman_file_order_does_not_change_routes(self):
        a = catalog.parse_podman_register(PLAIN, "a.go") | catalog.parse_podman_register(SUBROUTER, "b.go")
        b = catalog.parse_podman_register(SUBROUTER, "b.go") | catalog.parse_podman_register(PLAIN, "a.go")
        self.assertEqual(catalog.render(a, "u"), catalog.render(b, "u"))


if __name__ == "__main__":
    unittest.main()
