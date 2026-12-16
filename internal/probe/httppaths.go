package probe

// HTTP follow-up probes. Each asks for a path that the product's own
// documentation publishes as an unauthenticated status or version endpoint.
// They run only after GET / has shown that the port speaks HTTP and no
// specific fingerprint has identified it, so an ordinary web server sees
// at most a handful of extra GET requests, the same as a browser following
// links.

// Ports where the products behind these paths listen by default, as their
// documentation states.
const (
	portEtcdClient   = 2379 // etcd client URL, IANA etcd-client
	portDockerAPI    = 2375 // Docker Engine API without TLS, IANA docker
	portGrafana      = 3000 // Grafana and Gitea default HTTP port
	portVault        = 8200 // HashiCorp Vault listener
	portConsulHTTP   = 8500 // HashiCorp Consul HTTP API
	portTraefikAdmin = 8080 // Traefik "traefik" entry point (api.insecure)
	portRegistry     = 5000 // container image registry (CNCF Distribution "http.addr" example)
)

// httpPathProbe builds a follow-up probe that sends GET for path.
func httpPathProbe(id, path, spec string, ports ...int) Probe {
	return Probe{
		ID:      id,
		Service: serviceHTTP,
		Spec:    spec,
		Ports:   ports,
		exchange: func(s *session) []byte {
			return s.httpGet(path)
		},
	}
}

// confirming builds a follow-up that is sent only to a port whose
// application has already been named (see Probe.Confirming). The address
// it asks for belongs to one application, so sending it to every web
// server would be wasted requests in their logs.
func confirming(id, path, spec string) Probe {
	p := httpPathProbe(id, path, spec)
	p.Confirming = true
	return p
}

// httpFollowUps are tried in this order, those hinted by the port first.
var httpFollowUps = []Probe{
	// etcd: "curl http://localhost:2379/version" in the etcd upgrade guides;
	// the Docker Engine API documents GET /version as well.
	httpPathProbe(IDHTTPVersion, "/version",
		"https://etcd.io/docs/v3.5/upgrades/upgrade_3_2/ (GET /version); https://docs.docker.com/reference/api/engine/ (GET /version)",
		portEtcdClient, portDockerAPI),
	// Grafana Health API, no authentication in the documented example.
	httpPathProbe(IDHTTPAPIHealth, "/api/health",
		"https://grafana.com/docs/grafana/latest/developers/http_api/other/ (Health API)",
		portGrafana),
	// Traefik API, served on the "traefik" entry point when api.insecure is set.
	httpPathProbe(IDHTTPAPIVersion, "/api/version",
		"https://doc.traefik.io/traefik/reference/install-configuration/api-dashboard/ (GET /api/version)",
		portTraefikAdmin),
	// Gitea REST API, operation getVersion in the published Swagger document.
	httpPathProbe(IDHTTPAPIV1Ver, "/api/v1/version",
		"https://docs.gitea.com/development/api-usage (Swagger document, operation getVersion)",
		portGrafana),
	// Vault health endpoint, called without a token in the documented sample.
	httpPathProbe(IDHTTPVaultHealth, "/v1/sys/health",
		"https://developer.hashicorp.com/vault/api-docs/system/health (GET /sys/health)",
		portVault),
	// Consul agent version endpoint; the documentation lists no ACL requirement.
	httpPathProbe(IDHTTPConsulVer, "/v1/agent/version",
		"https://developer.hashicorp.com/consul/api-docs/agent (GET /agent/version, ACL: none)",
		portConsulHTTP),
	// Container image registries: the OCI Distribution Specification makes
	// GET /v2/ the check that a server implements the registry API. A
	// registry says nothing about itself at "/", so this one is asked of
	// any web server not yet identified.
	httpPathProbe(IDHTTPRegistryV2, "/v2/",
		"https://github.com/opencontainers/distribution-spec/blob/main/spec.md (end-1, GET /v2/)",
		portRegistry),
	// OWASP Juice Shop serves its version here; the route is in the
	// project's own source, which is under the MIT licence.
	confirming(IDHTTPJuiceShop, "/rest/admin/application-version",
		"https://github.com/juice-shop/juice-shop/blob/master/routes/appVersion.ts (GET /rest/admin/application-version)"),
	// Prometheus HTTP API, "Build Information".
	confirming(IDHTTPPrometheus, "/api/v1/status/buildinfo",
		"https://prometheus.io/docs/prometheus/latest/querying/api/#build-information (GET /api/v1/status/buildinfo)"),
	// Portainer API, operation systemStatus, which its documentation marks
	// "Access policy: public": the sign-in page itself asks for it. The
	// annotation is in the project's own source, under the zlib licence.
	confirming(IDHTTPPortainer, "/api/system/status",
		"https://docs.portainer.io/api/docs and https://github.com/portainer/portainer/blob/develop/api/http/handler/system/status.go (operation systemStatus, GET /system/status, access policy: public)"),
}
