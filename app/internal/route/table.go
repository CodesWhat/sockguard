package route

// Upstream router files that register the routes below. Podman's files are
// under pkg/api/server at the commit the catalog pins.
const (
	srcBuildkitRegistry = "app/internal/buildkitproxy/registry.go"
	srcMobyBuild        = "moby api/server/router/build/build.go"
	srcMobyCheckpoint   = "moby api/server/router/checkpoint/checkpoint.go"
	srcMobyContainer    = "moby api/server/router/container/container.go"
	srcMobyDebug        = "moby api/server/router/debug/debug.go"
	srcMobyDistribution = "moby api/server/router/distribution/distribution.go"
	srcMobyGrpc         = "moby api/server/router/grpc/grpc.go"
	srcMobyImage        = "moby api/server/router/image/image.go"
	srcMobyNetwork      = "moby api/server/router/network/network.go"
	srcMobyPlugin       = "moby api/server/router/plugin/plugin.go"
	srcMobySession      = "moby api/server/router/session/session.go"
	srcMobySwarm        = "moby api/server/router/swarm/cluster.go"
	srcMobySystem       = "moby api/server/router/system/system.go"
	srcMobyVolume       = "moby api/server/router/volume/volume.go"
	srcPodmanArchive    = "podman pkg/api/server/register_archive.go"
	srcPodmanContainers = "podman pkg/api/server/register_containers.go"
	srcPodmanExec       = "podman pkg/api/server/register_exec.go"
	srcPodmanGenerate   = "podman pkg/api/server/register_generate.go"
	srcPodmanImages     = "podman pkg/api/server/register_images.go"
	srcPodmanKube       = "podman pkg/api/server/register_kube.go"
	srcPodmanManifest   = "podman pkg/api/server/register_manifest.go"
	srcPodmanNetworks   = "podman pkg/api/server/register_networks.go"
	srcPodmanPods       = "podman pkg/api/server/register_pods.go"
	srcPodmanSecrets    = "podman pkg/api/server/register_secrets.go" // #nosec G101 -- a router file name, not a credential.
	srcPodmanVolumes    = "podman pkg/api/server/register_volumes.go"
)

// table has one Entry per route in the engine and Podman API catalog
// (known_api_routes.json, embedded by catalog.go), written in the upstream router's
// own grammar. Where the catalog spells a Docker parameter {id} or {name} and
// moby registers {name:.*}, the template here is moby's, and the catalog row
// is an alias for it (see aliases_test.go). Podman's compat layer registers a
// single-segment {name} on several of those routes; a compat row uses moby's
// wider grammar, since Lookup does not know which engine will answer.
//
// Rows are grouped by family and, within a family, listed from the literal
// routes to the greedy ones, the more specific greedy template first. A row's
// Order is its position here, so that order is what decides between two greedy
// templates that match one path. Only a handful of greedy pairs overlap (see
// knownOverlaps in route_test.go). For those the order follows cmd/rules.go's
// notes on Podman's registration (push, tag and untag ahead of the image SCP
// catch-all; the manifest registry push ahead of the bare manifest route). The
// rest of the Podman order has not been compared with register_*.go.
//
// Fields left at their zero value are omitted from a row: FlavorDocker,
// KindNone, NameNone, EffectRead, StreamNever and HookNone. A row with no Hook
// is not necessarily uninspected: a blind-write route has no body inspector to
// name.
var table = []Entry{
	// _ping
	{Method: "GET", Pattern: "/_ping", Flavor: FlavorCompat, Source: srcMobySystem},
	{Method: "HEAD", Pattern: "/_ping", Flavor: FlavorCompat, Source: srcMobySystem},

	// events
	{Method: "GET", Pattern: "/events", Flavor: FlavorCompat, Stream: StreamAlways, Source: srcMobySystem},

	// info
	{Method: "GET", Pattern: "/info", Flavor: FlavorCompat, Source: srcMobySystem},

	// version
	{Method: "GET", Pattern: "/version", Flavor: FlavorCompat, Source: srcMobySystem},

	// system
	{Method: "GET", Pattern: "/system/df", Flavor: FlavorCompat, Stream: StreamHeaderOnly, Source: srcMobySystem},

	// auth
	{Method: "POST", Pattern: "/auth", Flavor: FlavorCompat, Source: srcMobySystem}, // A registry credential check; changes no daemon state (cmd reviewedWriteRoutes), so Read.

	// containers
	{Method: "GET", Pattern: "/containers/json", Flavor: FlavorCompat, Kind: KindContainer, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/create", Flavor: FlavorCompat, Kind: KindContainer, Effect: EffectCreate, Hook: HookContainerCreate, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/prune", Flavor: FlavorCompat, Kind: KindContainer, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/attach/ws", Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Stream: StreamAlways, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/archive", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/changes", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Source: srcMobyContainer},
	{Method: "HEAD", Pattern: "/containers/{name:.*}/archive", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/restart", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Stream: StreamGraceBound, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/unpause", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyContainer},
	{Method: "PUT", Pattern: "/containers/{name:.*}/archive", BodySensitive: true, Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Stream: StreamLongFinite, Hook: HookContainerArchive, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/export", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/attach", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Stream: StreamUpgrade, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/rename", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/resize", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/update", BodySensitive: true, Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Hook: HookContainerUpdate, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/stats", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Stream: StreamQueryStreamDefTrue, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/pause", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/start", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Hook: HookContainerStart, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/json", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/logs", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Stream: StreamQueryFollow, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/exec", BodySensitive: true, Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectCreate, Hook: HookExec, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/kill", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/stop", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Stream: StreamGraceBound, Source: srcMobyContainer},
	{Method: "POST", Pattern: "/containers/{name:.*}/wait", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Stream: StreamAlways, Source: srcMobyContainer},
	{Method: "GET", Pattern: "/containers/{name:.*}/top", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Stream: StreamQueryStream, Source: srcMobyContainer}, // Streams only on a Podman upstream; Docker ignores ?stream. proxy's parity test confirms it.
	// Experimental: a daemon started with --experimental registers the checkpoint router ahead of the container router.
	{Method: "DELETE", Pattern: "/containers/{name}/checkpoints/{checkpoint}", BodySensitive: true, Kind: KindContainer, Name: NameSegment, Effect: EffectDelete, Hook: HookContainerRemove, Source: srcMobyCheckpoint}, // Hook and BodySensitive although it reads no remove query: the filter has always run the remove gates on it (the greedy container delete took it) and the startup refusal has always probed it with the checkpoint writes. Both stay.
	{Method: "GET", Pattern: "/containers/{name:.*}/checkpoints", Kind: KindContainer, Name: NameGreedy, Effect: EffectExfil, Source: srcMobyCheckpoint},                                                                // Lists the entries of a caller-chosen directory on the daemon host (?dir=).
	{Method: "POST", Pattern: "/containers/{name:.*}/checkpoints", BodySensitive: true, Kind: KindContainer, Name: NameGreedy, Effect: EffectCreate, Source: srcMobyCheckpoint},
	{Method: "DELETE", Pattern: "/containers/{name:.*}", Flavor: FlavorCompat, Kind: KindContainer, Name: NameGreedy, Effect: EffectDelete, Hook: HookContainerRemove, Source: srcMobyContainer},

	// commit
	{Method: "POST", Pattern: "/commit", Flavor: FlavorCompat, Kind: KindContainer, Name: NameQuery, Effect: EffectCreate, Stream: StreamLongFinite, Source: srcMobyContainer},

	// exec
	{Method: "POST", Pattern: "/exec/{name:.*}/resize", Flavor: FlavorCompat, Kind: KindExec, Name: NameGreedy, Effect: EffectMutate, Hook: HookExec, Source: srcMobyContainer},                                            // moby registers this greedy (router/container/container.go). apipath, filter and proxy read one segment; each records it in knownDrift.
	{Method: "POST", Pattern: "/exec/{name:.*}/start", BodySensitive: true, Flavor: FlavorCompat, Kind: KindExec, Name: NameGreedy, Effect: EffectMutate, Stream: StreamUpgrade, Hook: HookExec, Source: srcMobyContainer}, // moby registers this greedy (router/container/container.go). apipath, filter and proxy read one segment; each records it in knownDrift.
	{Method: "GET", Pattern: "/exec/{id:.*}/json", Flavor: FlavorCompat, Kind: KindExec, Name: NameGreedy, Source: srcMobyContainer},                                                                                       // moby registers this greedy (router/container/container.go). apipath, filter and proxy read one segment; each records it in knownDrift.

	// images
	{Method: "GET", Pattern: "/images/get", Flavor: FlavorCompat, Kind: KindImage, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcMobyImage},
	{Method: "GET", Pattern: "/images/json", Flavor: FlavorCompat, Kind: KindImage, Source: srcMobyImage},
	{Method: "GET", Pattern: "/images/search", Flavor: FlavorCompat, Kind: KindImage, Source: srcMobyImage},
	{Method: "POST", Pattern: "/images/create", BodySensitive: true, Flavor: FlavorCompat, Kind: KindImage, Name: NameQuery, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookImagePull, Source: srcMobyImage},
	{Method: "POST", Pattern: "/images/load", BodySensitive: true, Flavor: FlavorCompat, Kind: KindImage, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookImageLoad, Source: srcMobyImage},
	{Method: "POST", Pattern: "/images/prune", Flavor: FlavorCompat, Kind: KindImage, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcMobyImage},
	{Method: "GET", Pattern: "/images/{name:.*}/attestations", Kind: KindImage, Name: NameGreedy, Source: srcMobyImage},
	{Method: "GET", Pattern: "/images/{name:.*}/history", Flavor: FlavorCompat, Kind: KindImage, Name: NameGreedy, Source: srcMobyImage},
	{Method: "GET", Pattern: "/images/{name:.*}/json", Flavor: FlavorCompat, Kind: KindImage, Name: NameGreedy, Source: srcMobyImage},
	{Method: "POST", Pattern: "/images/{name:.*}/push", Flavor: FlavorCompat, Kind: KindImage, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Hook: HookImagePush, Source: srcMobyImage},
	{Method: "GET", Pattern: "/images/{name:.*}/get", Flavor: FlavorCompat, Kind: KindImage, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcMobyImage},
	{Method: "POST", Pattern: "/images/{name:.*}/tag", Flavor: FlavorCompat, Kind: KindImage, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyImage},
	{Method: "DELETE", Pattern: "/images/{name:.*}", Flavor: FlavorCompat, Kind: KindImage, Name: NameGreedy, Effect: EffectDelete, Source: srcMobyImage},

	// distribution
	{Method: "GET", Pattern: "/distribution/{name:.*}/json", Name: NameGreedy, Hook: HookDistribution, Source: srcMobyDistribution}, // Kind none: the name is a reference the daemon sends to a registry, not a local image, so ownership and visibility have nothing to check it against.

	// build
	{Method: "POST", Pattern: "/build", BodySensitive: true, Flavor: FlavorCompat, Kind: KindImage, Name: NameQuery, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookBuild, Source: srcMobyBuild},
	{Method: "POST", Pattern: "/build/prune", Effect: EffectDelete, Stream: StreamLongFinite, Source: srcMobyBuild}, // Kind none: the build cache is not an image and carries no owner label.
	{Method: "POST", Pattern: "/build/cancel", Effect: EffectMutate, Source: srcMobyBuild},                          // Kind none, like /build/prune: a build is named by a query id, not a resource that carries an owner label.

	// session
	{Method: "POST", Pattern: "/session", Effect: EffectMutate, Stream: StreamLongFinite, Hook: HookBuildkitTunnel, Source: srcMobySession}, // LongFinite matches proxy/timeout.go (the parity test confirms it); the hijack layer upgrades the connection separately.

	// grpc
	{Method: "POST", Pattern: "/grpc", Effect: EffectMutate, Stream: StreamLongFinite, Hook: HookBuildkitTunnel, Source: srcMobyGrpc}, // LongFinite matches proxy/timeout.go (the parity test confirms it); the hijack layer upgrades the connection separately.

	// networks
	{Method: "GET", Pattern: "/networks", Flavor: FlavorCompat, Kind: KindNetwork, Source: srcMobyNetwork},
	{Method: "POST", Pattern: "/networks/create", BodySensitive: true, Flavor: FlavorCompat, Kind: KindNetwork, Effect: EffectCreate, Hook: HookNetwork, Source: srcMobyNetwork},
	{Method: "POST", Pattern: "/networks/prune", Flavor: FlavorCompat, Kind: KindNetwork, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcMobyNetwork},
	{Method: "POST", Pattern: "/networks/{id:.*}/disconnect", BodySensitive: true, Flavor: FlavorCompat, Kind: KindNetwork, Name: NameGreedy, Effect: EffectMutate, Hook: HookNetwork, Source: srcMobyNetwork},
	{Method: "POST", Pattern: "/networks/{id:.*}/connect", BodySensitive: true, Flavor: FlavorCompat, Kind: KindNetwork, Name: NameGreedy, Effect: EffectMutate, Hook: HookNetwork, Source: srcMobyNetwork},
	{Method: "GET", Pattern: "/networks/{id:.+}", Flavor: FlavorCompat, Kind: KindNetwork, Name: NameGreedy, Source: srcMobyNetwork},
	{Method: "DELETE", Pattern: "/networks/{id:.*}", Flavor: FlavorCompat, Kind: KindNetwork, Name: NameGreedy, Effect: EffectDelete, Source: srcMobyNetwork},

	// volumes
	{Method: "GET", Pattern: "/volumes", Flavor: FlavorCompat, Kind: KindVolume, Source: srcMobyVolume},
	{Method: "POST", Pattern: "/volumes/create", BodySensitive: true, Flavor: FlavorCompat, Kind: KindVolume, Effect: EffectCreate, Hook: HookVolume, Source: srcMobyVolume},
	{Method: "POST", Pattern: "/volumes/prune", Flavor: FlavorCompat, Kind: KindVolume, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcMobyVolume},
	{Method: "GET", Pattern: "/volumes/{name:.*}", Flavor: FlavorCompat, Kind: KindVolume, Name: NameGreedy, Source: srcMobyVolume},
	{Method: "PUT", Pattern: "/volumes/{name:.*}", BodySensitive: true, Flavor: FlavorCompat, Kind: KindVolume, Name: NameGreedy, Effect: EffectMutate, Hook: HookVolumeUpdate, Source: srcMobyVolume},
	{Method: "DELETE", Pattern: "/volumes/{name:.*}", Flavor: FlavorCompat, Kind: KindVolume, Name: NameGreedy, Effect: EffectDelete, Source: srcMobyVolume},

	// plugins
	{Method: "GET", Pattern: "/plugins", Kind: KindPlugin, Source: srcMobyPlugin},
	{Method: "GET", Pattern: "/plugins/privileges", Kind: KindPlugin, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/create", BodySensitive: true, Kind: KindPlugin, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookPlugin, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/pull", BodySensitive: true, Kind: KindPlugin, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookPlugin, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/{name:.*}/disable", Kind: KindPlugin, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/{name:.*}/upgrade", BodySensitive: true, Kind: KindPlugin, Name: NameGreedy, Effect: EffectUpgrade, Stream: StreamLongFinite, Hook: HookPlugin, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/{name:.*}/enable", Kind: KindPlugin, Name: NameGreedy, Effect: EffectMutate, Source: srcMobyPlugin},
	{Method: "GET", Pattern: "/plugins/{name:.*}/json", Kind: KindPlugin, Name: NameGreedy, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/{name:.*}/push", Kind: KindPlugin, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Hook: HookImagePush, Source: srcMobyPlugin},
	{Method: "POST", Pattern: "/plugins/{name:.*}/set", BodySensitive: true, Kind: KindPlugin, Name: NameGreedy, Effect: EffectMutate, Hook: HookPlugin, Source: srcMobyPlugin},
	{Method: "DELETE", Pattern: "/plugins/{name:.*}", Kind: KindPlugin, Name: NameGreedy, Effect: EffectDelete, Source: srcMobyPlugin},

	// swarm
	{Method: "GET", Pattern: "/swarm", Kind: KindSwarm, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/swarm/unlockkey", Kind: KindSwarm, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/swarm/init", BodySensitive: true, Kind: KindSwarm, Effect: EffectCreate, Hook: HookSwarm, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/swarm/join", BodySensitive: true, Kind: KindSwarm, Effect: EffectMutate, Hook: HookSwarm, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/swarm/leave", Kind: KindSwarm, Effect: EffectMutate, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/swarm/unlock", BodySensitive: true, Kind: KindSwarm, Effect: EffectMutate, Hook: HookSwarm, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/swarm/update", BodySensitive: true, Kind: KindSwarm, Effect: EffectMutate, Hook: HookSwarm, Source: srcMobySwarm},

	// services
	{Method: "GET", Pattern: "/services", Kind: KindService, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/services/create", BodySensitive: true, Kind: KindService, Effect: EffectCreate, Hook: HookService, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/services/{id}", Kind: KindService, Name: NameSegment, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/services/{id}/logs", Kind: KindService, Name: NameSegment, Effect: EffectExfil, Stream: StreamQueryFollow, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/services/{id}/update", BodySensitive: true, Kind: KindService, Name: NameSegment, Effect: EffectMutate, Hook: HookService, Source: srcMobySwarm},
	{Method: "DELETE", Pattern: "/services/{id}", Kind: KindService, Name: NameSegment, Effect: EffectDelete, Source: srcMobySwarm},

	// nodes
	{Method: "GET", Pattern: "/nodes", Kind: KindNode, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/nodes/{id}", Kind: KindNode, Name: NameSegment, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/nodes/{id}/update", BodySensitive: true, Kind: KindNode, Name: NameSegment, Effect: EffectMutate, Hook: HookNode, Source: srcMobySwarm},
	{Method: "DELETE", Pattern: "/nodes/{id}", Kind: KindNode, Name: NameSegment, Effect: EffectDelete, Source: srcMobySwarm},

	// tasks
	{Method: "GET", Pattern: "/tasks", Kind: KindTask, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/tasks/{id}", Kind: KindTask, Name: NameSegment, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/tasks/{id}/logs", Kind: KindTask, Name: NameSegment, Effect: EffectExfil, Stream: StreamQueryFollow, Source: srcMobySwarm},

	// secrets
	{Method: "GET", Pattern: "/secrets", Flavor: FlavorCompat, Kind: KindSecret, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/secrets/create", BodySensitive: true, Flavor: FlavorCompat, Kind: KindSecret, Effect: EffectCreate, Hook: HookSecret, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/secrets/{id}", Flavor: FlavorCompat, Kind: KindSecret, Name: NameSegment, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/secrets/{id}/update", Flavor: FlavorCompat, Kind: KindSecret, Name: NameSegment, Effect: EffectMutate, Source: srcMobySwarm},
	{Method: "DELETE", Pattern: "/secrets/{id}", Flavor: FlavorCompat, Kind: KindSecret, Name: NameSegment, Effect: EffectDelete, Source: srcMobySwarm},

	// configs
	{Method: "GET", Pattern: "/configs", Kind: KindConfig, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/configs/create", BodySensitive: true, Kind: KindConfig, Effect: EffectCreate, Hook: HookConfig, Source: srcMobySwarm},
	{Method: "GET", Pattern: "/configs/{id}", Kind: KindConfig, Name: NameSegment, Source: srcMobySwarm},
	{Method: "POST", Pattern: "/configs/{id}/update", Kind: KindConfig, Name: NameSegment, Effect: EffectMutate, Source: srcMobySwarm},
	{Method: "DELETE", Pattern: "/configs/{id}", Kind: KindConfig, Name: NameSegment, Effect: EffectDelete, Source: srcMobySwarm},

	// debug
	{Method: "GET", Pattern: "/debug/pprof/", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "GET", Pattern: "/debug/pprof/cmdline", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "GET", Pattern: "/debug/pprof/profile", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "GET", Pattern: "/debug/pprof/symbol", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "GET", Pattern: "/debug/pprof/trace", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "GET", Pattern: "/debug/vars", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "POST", Pattern: "/debug/pprof/symbol", Effect: EffectExfil, Source: srcMobyDebug},
	{Method: "GET", Pattern: "/debug/pprof/{name}", Name: NameSegment, Effect: EffectExfil, Source: srcMobyDebug},

	// buildkit
	// Opaque BuildKit and containerd gRPC methods, reached over the /grpc and /session tunnels. Kind none: they name
	// no Docker resource. Effect Mutate: the path does not say what an RPC does, and cmd treats every one as a write
	// that the default-deny buildkitproxy registry decides. The Control/* methods carry HookBuildkitTunnel, which
	// filter confirms.
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Abort", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Delete", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Info", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/List", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/ListStatuses", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Read", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Status", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Update", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/containerd.services.content.v1.Content/Write", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/grpc.health.v1.Health/Check", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/grpc.health.v1.Health/Watch", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.secrets.v1.Secrets/GetSecret", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/DiskUsage", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/Info", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/ListWorkers", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/ListenBuildHistory", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/Prune", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/Session", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/Solve", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/Status", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.Control/UpdateBuildHistory", Effect: EffectMutate, Hook: HookBuildkitTunnel, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/Evaluate", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ExecProcess", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/Inputs", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/NewContainer", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/Ping", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ReadDir", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ReadDirContainer", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ReadFile", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ReadFileContainer", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ReleaseContainer", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ResolveImageConfig", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/ResolveSourceMeta", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/Return", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/Solve", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/StatFile", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/StatFileContainer", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.frontend.LLBBridge/Warn", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.buildkit.v1.sourcepolicy.policysession.PolicyVerifier/CheckPolicy", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.exporter.v1.Exporter/FinalizeExport", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.exporter.v1.Exporter/FindExporters", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.Auth/Credentials", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.Auth/FetchToken", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.Auth/GetTokenAuthority", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.Auth/VerifyTokenAuthority", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.FileSend/DiffCopy", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.FileSync/DiffCopy", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.filesync.v1.FileSync/TarStream", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.sshforward.v1.SSH/CheckAgent", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.sshforward.v1.SSH/ForwardAgent", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/moby.upload.v1.Upload/Pull", Effect: EffectMutate, Source: srcBuildkitRegistry},
	{Method: "POST", Pattern: "/opentelemetry.proto.collector.trace.v1.TraceService/Export", Effect: EffectMutate, Source: srcBuildkitRegistry},

	// libpod/_ping
	{Method: "GET", Pattern: "/libpod/_ping", Flavor: FlavorLibpod},
	{Method: "HEAD", Pattern: "/libpod/_ping", Flavor: FlavorLibpod},

	// libpod/artifacts
	{Method: "GET", Pattern: "/libpod/artifacts/json", Flavor: FlavorLibpod, Kind: KindArtifact},
	{Method: "POST", Pattern: "/libpod/artifacts/add", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameQuery, Effect: EffectCreate},
	{Method: "POST", Pattern: "/libpod/artifacts/local/add", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameQuery, Effect: EffectCreate},
	{Method: "POST", Pattern: "/libpod/artifacts/pull", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameQuery, Effect: EffectCreate},
	{Method: "DELETE", Pattern: "/libpod/artifacts/remove", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameQuery, Effect: EffectDelete},
	{Method: "GET", Pattern: "/libpod/artifacts/{name:.*}/extract", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameGreedy, Effect: EffectExfil},
	{Method: "GET", Pattern: "/libpod/artifacts/{name:.*}/json", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameGreedy},
	{Method: "POST", Pattern: "/libpod/artifacts/{name:.*}/push", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameGreedy, Effect: EffectExfil}, // Exfil: reads a local artifact and transmits it to a registry the caller names, like the image and manifest pushes. Owner isolation also refuses it as an unscopeable artifact write (filter.LibpodArtifactPushPath).
	{Method: "DELETE", Pattern: "/libpod/artifacts/{name:.*}", Flavor: FlavorLibpod, Kind: KindArtifact, Name: NameGreedy, Effect: EffectDelete},

	// libpod/autoupdate
	{Method: "POST", Pattern: "/libpod/autoupdate", BodySensitive: true, Flavor: FlavorLibpod, Effect: EffectExfil}, // Exfil: the report names every unit on the host. It is also a body-sensitive write (the unit restarts); a route can sit on both cmd lists, and Effect records the read side.

	// libpod/build
	{Method: "POST", Pattern: "/libpod/build", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Name: NameQuery, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookBuild},

	// libpod/commit
	{Method: "POST", Pattern: "/libpod/commit", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameQuery, Effect: EffectCreate, Stream: StreamLongFinite},

	// libpod/containers
	{Method: "GET", Pattern: "/libpod/containers/json", Flavor: FlavorLibpod, Kind: KindContainer, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/showmounted", Flavor: FlavorLibpod, Kind: KindContainer, Effect: EffectExfil, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/stats", Flavor: FlavorLibpod, Kind: KindContainer, Stream: StreamQueryStreamDefTrue, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/create", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindContainer, Effect: EffectCreate, Hook: HookLibpodContainerCreate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/prune", Flavor: FlavorLibpod, Kind: KindContainer, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/archive", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcPodmanArchive},
	{Method: "GET", Pattern: "/libpod/containers/{name}/changes", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/exists", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/export", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/json", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/logs", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Stream: StreamQueryFollow, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/stats", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Stream: StreamQueryStreamDefTrue, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name}/top", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Stream: StreamQueryStream, Source: srcPodmanContainers},
	{Method: "HEAD", Pattern: "/libpod/containers/{name}/archive", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Source: srcPodmanArchive},
	{Method: "POST", Pattern: "/libpod/containers/{name}/attach", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Stream: StreamUpgrade, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/checkpoint", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/exec", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectCreate, Hook: HookExec, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/init", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/kill", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/mount", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectExfil, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/pause", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/rename", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/resize", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/restart", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Stream: StreamGraceBound, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/restore", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/start", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/stop", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Stream: StreamGraceBound, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/unmount", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/unpause", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/update", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Hook: HookLibpodContainerUpdate, Source: srcPodmanContainers},
	{Method: "POST", Pattern: "/libpod/containers/{name}/wait", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Stream: StreamAlways, Source: srcPodmanContainers},
	{Method: "PUT", Pattern: "/libpod/containers/{name}/archive", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectMutate, Stream: StreamLongFinite, Hook: HookContainerArchive, Source: srcPodmanArchive},
	{Method: "DELETE", Pattern: "/libpod/containers/{name}", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameSegment, Effect: EffectDelete, Hook: HookContainerRemove, Source: srcPodmanContainers},
	{Method: "GET", Pattern: "/libpod/containers/{name:.*}/healthcheck", Flavor: FlavorLibpod, Kind: KindContainer, Name: NameGreedy, Effect: EffectMutate, Source: srcPodmanContainers}, // Mutate: despite the GET, the handler runs the container's healthcheck command inside it and records the result. No cmd list classifies it.

	// libpod/events
	{Method: "GET", Pattern: "/libpod/events", Flavor: FlavorLibpod, Stream: StreamAlways},

	// libpod/exec
	{Method: "GET", Pattern: "/libpod/exec/{id}/json", Flavor: FlavorLibpod, Kind: KindExec, Name: NameSegment, Source: srcPodmanExec},
	{Method: "POST", Pattern: "/libpod/exec/{id}/kill", Flavor: FlavorLibpod, Kind: KindExec, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanExec},
	{Method: "POST", Pattern: "/libpod/exec/{id}/remove", Flavor: FlavorLibpod, Kind: KindExec, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanExec},
	{Method: "POST", Pattern: "/libpod/exec/{id}/resize", Flavor: FlavorLibpod, Kind: KindExec, Name: NameSegment, Effect: EffectMutate, Hook: HookExec, Source: srcPodmanExec},
	{Method: "POST", Pattern: "/libpod/exec/{id}/start", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindExec, Name: NameSegment, Effect: EffectMutate, Stream: StreamUpgrade, Hook: HookExec, Source: srcPodmanExec},

	// libpod/generate
	{Method: "GET", Pattern: "/libpod/generate/kube", Flavor: FlavorLibpod, Effect: EffectExfil, Source: srcPodmanGenerate},
	{Method: "GET", Pattern: "/libpod/generate/{name:.*}/systemd", Flavor: FlavorLibpod, Name: NameGreedy, Effect: EffectExfil, Source: srcPodmanGenerate}, // Kind none: the name may be a container or a pod, so no one kind fits. filter refuses it under owner isolation (LookupLibpodUnscopeableRead).

	// libpod/images
	{Method: "GET", Pattern: "/libpod/images/export", Flavor: FlavorLibpod, Kind: KindImage, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/json", Flavor: FlavorLibpod, Kind: KindImage, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/search", Flavor: FlavorLibpod, Kind: KindImage, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/import", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Name: NameQuery, Effect: EffectCreate, Hook: HookLibpodImageImport, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/load", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookImageLoad, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/prune", Flavor: FlavorLibpod, Kind: KindImage, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/pull", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Name: NameQuery, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookLibpodImagePull, Source: srcPodmanImages},
	{Method: "DELETE", Pattern: "/libpod/images/remove", Flavor: FlavorLibpod, Kind: KindImage, Name: NameQuery, Effect: EffectDelete, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name}/changes", Flavor: FlavorLibpod, Kind: KindImage, Name: NameSegment, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name:.*}/history", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name:.*}/resolve", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name:.*}/exists", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/{name:.*}/untag", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Effect: EffectMutate, Escaped: true, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name:.*}/json", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name:.*}/tree", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/{name:.*}/push", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Hook: HookImagePush, Escaped: true, Source: srcPodmanImages},
	{Method: "GET", Pattern: "/libpod/images/{name:.*}/get", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/{name:.*}/tag", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Effect: EffectMutate, Escaped: true, Source: srcPodmanImages},
	{Method: "POST", Pattern: "/libpod/images/scp/{name:.*}", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Effect: EffectExfil, Escaped: true, Source: srcPodmanImages}, // Exfil: sends a local image to an SSH host the caller names. It is also a body-sensitive write; a route can sit on both cmd lists, and Effect records the read side.
	{Method: "DELETE", Pattern: "/libpod/images/{name:.*}", Flavor: FlavorLibpod, Kind: KindImage, Name: NameGreedy, Effect: EffectDelete, Source: srcPodmanImages},

	// libpod/info
	{Method: "GET", Pattern: "/libpod/info", Flavor: FlavorLibpod},

	// libpod/kube
	{Method: "GET", Pattern: "/libpod/kube/generate", Flavor: FlavorLibpod, Effect: EffectExfil, Source: srcPodmanKube},
	{Method: "POST", Pattern: "/libpod/kube/apply", BodySensitive: true, Flavor: FlavorLibpod, Effect: EffectCreate, Source: srcPodmanKube}, // No inspector exists (blind write on rules.go); HookNone is deliberate.
	{Method: "POST", Pattern: "/libpod/kube/play", BodySensitive: true, Flavor: FlavorLibpod, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookLibpodPlayKube, Source: srcPodmanKube},
	{Method: "DELETE", Pattern: "/libpod/kube/play", BodySensitive: true, Flavor: FlavorLibpod, Effect: EffectDelete, Hook: HookContainerRemove, Source: srcPodmanKube},

	// libpod/local
	{Method: "POST", Pattern: "/libpod/local/build", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Name: NameQuery, Effect: EffectCreate, Hook: HookBuild},
	{Method: "POST", Pattern: "/libpod/local/images/load", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindImage, Effect: EffectCreate, Hook: HookImageLoad},

	// libpod/manifests
	{Method: "POST", Pattern: "/libpod/manifests/create", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindManifest, Name: NameQuery, Effect: EffectCreate, Hook: HookLibpodManifest, Source: srcPodmanManifest},
	{Method: "POST", Pattern: "/libpod/manifests/{name}/push", Flavor: FlavorLibpod, Kind: KindManifest, Name: NameSegment, Effect: EffectExfil, Stream: StreamLongFinite, Hook: HookImagePush, Source: srcPodmanManifest},                        // LongFinite only below API v4 (legacyManifestAPIVersion); proxy records the v5 disagreement. Order against the bare POST route is pinned by knownOverlaps.
	{Method: "POST", Pattern: "/libpod/manifests/{name:.*}/registry/{destination:.*}", Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Effect: EffectExfil, Stream: StreamLongFinite, Hook: HookImagePush, Source: srcPodmanManifest}, // The second parameter is not exposed by Match; no consumer needs it yet. Registered ahead of the bare POST /libpod/manifests/{name:.*} per rules.go.
	{Method: "GET", Pattern: "/libpod/manifests/{name:.*}/exists", Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Source: srcPodmanManifest},
	{Method: "GET", Pattern: "/libpod/manifests/{name:.*}/json", Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Source: srcPodmanManifest},
	{Method: "POST", Pattern: "/libpod/manifests/{name:.*}/add", Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Effect: EffectMutate, Hook: HookLibpodManifest, Source: srcPodmanManifest},
	{Method: "POST", Pattern: "/libpod/manifests/{name:.*}", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Effect: EffectCreate, Hook: HookLibpodManifest, Source: srcPodmanManifest},
	{Method: "PUT", Pattern: "/libpod/manifests/{name:.*}", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Effect: EffectMutate, Hook: HookLibpodManifest, Source: srcPodmanManifest},
	{Method: "DELETE", Pattern: "/libpod/manifests/{name:.*}", Flavor: FlavorLibpod, Kind: KindManifest, Name: NameGreedy, Effect: EffectDelete, Source: srcPodmanManifest},

	// libpod/networks
	{Method: "GET", Pattern: "/libpod/networks/json", Flavor: FlavorLibpod, Kind: KindNetwork, Source: srcPodmanNetworks},
	{Method: "POST", Pattern: "/libpod/networks/create", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindNetwork, Effect: EffectCreate, Hook: HookLibpodNetwork, Source: srcPodmanNetworks},
	{Method: "POST", Pattern: "/libpod/networks/prune", Flavor: FlavorLibpod, Kind: KindNetwork, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcPodmanNetworks},
	{Method: "GET", Pattern: "/libpod/networks/{name}", Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Source: srcPodmanNetworks},
	{Method: "GET", Pattern: "/libpod/networks/{name}/exists", Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Source: srcPodmanNetworks},
	{Method: "GET", Pattern: "/libpod/networks/{name}/json", Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Source: srcPodmanNetworks},
	{Method: "POST", Pattern: "/libpod/networks/{name}/connect", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Effect: EffectMutate, Hook: HookLibpodNetwork, Source: srcPodmanNetworks},
	{Method: "POST", Pattern: "/libpod/networks/{name}/disconnect", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Effect: EffectMutate, Hook: HookLibpodNetwork, Source: srcPodmanNetworks},
	{Method: "POST", Pattern: "/libpod/networks/{name}/update", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Effect: EffectMutate, Hook: HookLibpodNetwork, Source: srcPodmanNetworks},
	{Method: "DELETE", Pattern: "/libpod/networks/{name}", Flavor: FlavorLibpod, Kind: KindNetwork, Name: NameSegment, Effect: EffectDelete, Source: srcPodmanNetworks},

	// libpod/play
	{Method: "POST", Pattern: "/libpod/play/kube", BodySensitive: true, Flavor: FlavorLibpod, Effect: EffectCreate, Stream: StreamLongFinite, Hook: HookLibpodPlayKube, Source: srcPodmanKube},
	{Method: "DELETE", Pattern: "/libpod/play/kube", BodySensitive: true, Flavor: FlavorLibpod, Effect: EffectDelete, Hook: HookContainerRemove, Source: srcPodmanKube},

	// libpod/pods
	{Method: "GET", Pattern: "/libpod/pods/json", Flavor: FlavorLibpod, Kind: KindPod, Source: srcPodmanPods},
	{Method: "GET", Pattern: "/libpod/pods/stats", Flavor: FlavorLibpod, Kind: KindPod, Source: srcPodmanPods}, // Podman streams this by default, but proxy does not classify pods/stats, so the table follows the code.
	{Method: "POST", Pattern: "/libpod/pods/create", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindPod, Effect: EffectCreate, Hook: HookLibpodPodCreate, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/prune", Flavor: FlavorLibpod, Kind: KindPod, Effect: EffectDelete, Stream: StreamLongFinite, Hook: HookLibpodPodPrune, Source: srcPodmanPods},
	{Method: "GET", Pattern: "/libpod/pods/{name}/exists", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Source: srcPodmanPods},
	{Method: "GET", Pattern: "/libpod/pods/{name}/json", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Source: srcPodmanPods},
	{Method: "GET", Pattern: "/libpod/pods/{name}/top", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectExfil, Stream: StreamQueryStream, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/{name}/kill", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/{name}/pause", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/{name}/restart", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectMutate, Stream: StreamGraceBound, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/{name}/start", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/{name}/stop", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectMutate, Stream: StreamGraceBound, Source: srcPodmanPods},
	{Method: "POST", Pattern: "/libpod/pods/{name}/unpause", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanPods},
	{Method: "DELETE", Pattern: "/libpod/pods/{name}", Flavor: FlavorLibpod, Kind: KindPod, Name: NameSegment, Effect: EffectDelete, Hook: HookContainerRemove, Source: srcPodmanPods},

	// libpod/quadlets
	{Method: "GET", Pattern: "/libpod/quadlets/json", Flavor: FlavorLibpod, Kind: KindQuadlet},
	{Method: "POST", Pattern: "/libpod/quadlets", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindQuadlet, Effect: EffectCreate},
	{Method: "DELETE", Pattern: "/libpod/quadlets", Flavor: FlavorLibpod, Kind: KindQuadlet, Effect: EffectDelete},
	{Method: "GET", Pattern: "/libpod/quadlets/{name}/exists", Flavor: FlavorLibpod, Kind: KindQuadlet, Name: NameSegment},
	{Method: "GET", Pattern: "/libpod/quadlets/{name}/file", Flavor: FlavorLibpod, Kind: KindQuadlet, Name: NameSegment, Effect: EffectExfil},
	{Method: "DELETE", Pattern: "/libpod/quadlets/{name}", Flavor: FlavorLibpod, Kind: KindQuadlet, Name: NameSegment, Effect: EffectDelete},

	// libpod/secrets
	{Method: "GET", Pattern: "/libpod/secrets/json", Flavor: FlavorLibpod, Kind: KindSecret, Source: srcPodmanSecrets},
	{Method: "POST", Pattern: "/libpod/secrets/create", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindSecret, Effect: EffectCreate, Hook: HookLibpodSecret, Source: srcPodmanSecrets},
	{Method: "GET", Pattern: "/libpod/secrets/{name}/exists", Flavor: FlavorLibpod, Kind: KindSecret, Name: NameSegment, Source: srcPodmanSecrets},
	{Method: "GET", Pattern: "/libpod/secrets/{name}/json", Flavor: FlavorLibpod, Kind: KindSecret, Name: NameSegment, Source: srcPodmanSecrets},
	{Method: "DELETE", Pattern: "/libpod/secrets/{name}", Flavor: FlavorLibpod, Kind: KindSecret, Name: NameSegment, Effect: EffectDelete, Source: srcPodmanSecrets},

	// libpod/swagger
	{Method: "GET", Pattern: "/libpod/swagger", Flavor: FlavorLibpod},

	// libpod/system
	{Method: "GET", Pattern: "/libpod/system/df", Flavor: FlavorLibpod, Stream: StreamHeaderOnly},
	{Method: "POST", Pattern: "/libpod/system/check", Flavor: FlavorLibpod, Effect: EffectMutate},
	{Method: "POST", Pattern: "/libpod/system/prune", Flavor: FlavorLibpod, Effect: EffectDelete, Stream: StreamLongFinite},

	// libpod/version
	{Method: "GET", Pattern: "/libpod/version", Flavor: FlavorLibpod},

	// libpod/volumes
	{Method: "GET", Pattern: "/libpod/volumes/json", Flavor: FlavorLibpod, Kind: KindVolume, Source: srcPodmanVolumes},
	{Method: "POST", Pattern: "/libpod/volumes/create", BodySensitive: true, Flavor: FlavorLibpod, Kind: KindVolume, Effect: EffectCreate, Hook: HookLibpodVolume, Source: srcPodmanVolumes},
	{Method: "POST", Pattern: "/libpod/volumes/prune", Flavor: FlavorLibpod, Kind: KindVolume, Effect: EffectDelete, Stream: StreamLongFinite, Source: srcPodmanVolumes},
	{Method: "GET", Pattern: "/libpod/volumes/{name}/exists", Flavor: FlavorLibpod, Kind: KindVolume, Name: NameSegment, Source: srcPodmanVolumes},
	{Method: "GET", Pattern: "/libpod/volumes/{name}/export", Flavor: FlavorLibpod, Kind: KindVolume, Name: NameSegment, Effect: EffectExfil, Source: srcPodmanVolumes},
	{Method: "GET", Pattern: "/libpod/volumes/{name}/json", Flavor: FlavorLibpod, Kind: KindVolume, Name: NameSegment, Source: srcPodmanVolumes},
	{Method: "POST", Pattern: "/libpod/volumes/{name}/import", Flavor: FlavorLibpod, Kind: KindVolume, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanVolumes},
	{Method: "POST", Pattern: "/libpod/volumes/{name}/rename", Flavor: FlavorLibpod, Kind: KindVolume, Name: NameSegment, Effect: EffectMutate, Source: srcPodmanVolumes},
	{Method: "DELETE", Pattern: "/libpod/volumes/{name}", Flavor: FlavorLibpod, Kind: KindVolume, Name: NameSegment, Effect: EffectDelete, Source: srcPodmanVolumes},
}
