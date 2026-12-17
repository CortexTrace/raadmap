package db

import (
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/cortextrace/raadmap/internal/fingerprint"
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/scan"
)

// storedObservation is the part of a collector observation the replay
// test needs.
type storedObservation struct {
	Image   string `yaml:"image"`
	Answers []struct {
		Probe string `yaml:"probe"`
		Data  string `yaml:"data"`
	} `yaml:"answers"`
}

// expectation is what the database must make of one observation.
type expectation struct {
	id, product, version, os string
}

// expected maps every file in db/observations/ to its identification. A new
// observation must be added here, which keeps the database honest: every
// entry stays proven against the answers it was written from.
var expected = map[string]expectation{
	"redis-7-alpine.yaml":              {"redis-info", "Redis", "7.4.11", "Linux"},
	"redis-7.4-alpine.yaml":            {"redis-info", "Redis", "7.4.8", "Linux"},
	"redis-7-alpine-requirepass.yaml":  {"redis-noauth", "Redis or Valkey", "", ""},
	"valkey-8-alpine.yaml":             {"valkey-info", "Valkey", "8.1.6", "Linux"},
	"valkey-8-alpine-requirepass.yaml": {"redis-noauth", "Redis or Valkey", "", ""},
	"nginx-1.27-alpine.yaml":           {"nginx-server-header", "nginx", "1.27.5", ""},
	"nginx-1.30.5-alpine.yaml":         {"nginx-server-header", "nginx", "1.30.5", ""},
	"nginx-1.30.5-alpine-tls.yaml":     {"nginx-server-header", "nginx", "1.30.5", ""},
	"httpd-2.4.49.yaml":                {"apache-httpd-server-header", "Apache httpd", "2.4.49", "Unix"},
	"httpd-2.4.25.yaml":                {"apache-httpd-server-header", "Apache httpd", "2.4.25", "Unix"},
	"postgres-16-alpine.yaml":          {"postgresql-auth-sasl", "PostgreSQL", "", ""},
	"postgres-16.6-alpine3.19.yaml":    {"postgresql-auth-sasl", "PostgreSQL", "", ""},
	"postgres-16-alpine-trust.yaml":    {"postgresql-auth-ok-then-error", "PostgreSQL", "", ""},
	"memcached-1.6-alpine.yaml":        {"memcached-version", "memcached", "1.6.46", ""},
	"memcached-1.5-alpine.yaml":        {"memcached-version", "memcached", "1.5.22", ""},
	"mosquitto-2.0.yaml":               {"mosquitto-sys-version", "Eclipse Mosquitto", "2.0.23", ""},
	"mosquitto-1.6.yaml":               {"mosquitto-sys-version", "Eclipse Mosquitto", "1.6.15", ""},
	"openssh-alpine-3.20.yaml":         {"openssh-banner", "OpenSSH", "9.7", ""},
	"openssh-alpine-3.19.yaml":         {"openssh-banner", "OpenSSH", "9.6", ""},
	"openssh-debian-12.yaml":           {"openssh-debian-release-banner", "OpenSSH", "9.2p1", "Debian 12"},
	"openssh-debian-13.yaml":           {"openssh-debian-release-banner", "OpenSSH", "10.0p2", "Debian 13"},
	"openssh-debian-13-default.yaml":   {"openssh-debian-release-banner", "OpenSSH", "10.0p2", "Debian 13"},
	"openssh-debian-13-refusing.yaml":  {"openssh-source-penalty", "OpenSSH", "", ""},
	"openssh-ubuntu-24.04.yaml":        {"openssh-ubuntu-banner", "OpenSSH", "9.6p1", "Ubuntu"},
	"cowrie-2222.yaml":                 {"openssh-debian-release-banner", "OpenSSH", "9.2p1", "Debian 12"},
	"dionaea-ftp.yaml":                 {"converted-ftp-gnu-smbftpd", "GNU SmbFTPD", "", "Linux"},
	"dionaea-smb.yaml":                 {"smb1-negotiate-response", "SMB server (SMB1)", "", ""},
	"dionaea-mysql.yaml":               {"mysql-handshake", "MySQL", "5.7.16", ""},
	"dionaea-memcached.yaml":           {"memcached-stats", "memcached", "1.4.25", ""},
	"conpot-ftp.yaml":                  {"", "", "", ""},
	"conpot-http.yaml":                 {"http-generic", "HTTP server", "", ""},
	"dionaea-pptp.yaml":                {"pptp-start-control-reply", "PPTP server", "", ""},
	"conpot-s7.yaml":                   {"s7-communication", "Siemens S7 controller", "", ""},
	"conpot-enip.yaml":                 {"enip-identity", "EtherNet/IP device", "20.11", ""},
	"mysql-8.4.yaml":                   {"mysql-handshake", "MySQL", "8.4.13", ""},
	"mysql-8.0.yaml":                   {"mysql-handshake", "MySQL", "8.0.46", ""},
	"mariadb-11.4.yaml":                {"mariadb-handshake", "MariaDB", "11.4.14", ""},
	"mariadb-10.11.yaml":               {"mariadb-handshake", "MariaDB", "10.11.20", ""},
	"mongo-8.0.yaml":                   {"mongodb-buildinfo", "MongoDB", "8.0.40", ""},
	"mongo-8.0-auth.yaml":              {"mongodb-buildinfo", "MongoDB", "8.0.40", ""},
	"mongo-4.2.yaml":                   {"mongodb-buildinfo", "MongoDB", "4.2.15", ""},
	"couchdb-3.4.yaml":                 {"couchdb-server-header", "Apache CouchDB", "3.4.3", ""},
	"couchdb-3.3.yaml":                 {"couchdb-server-header", "Apache CouchDB", "3.3.3", ""},
	"influxdb-2.7.yaml":                {"influxdb-version-header", "InfluxDB", "2.7.12", ""},
	"influxdb-1.11.yaml":               {"influxdb-version-header", "InfluxDB", "1.11.8", ""},
	"etcd-v3.5.17.yaml":                {"etcd-version", "etcd", "3.5.17", ""},
	"etcd-v3.6.6.yaml":                 {"etcd-version", "etcd", "3.6.6", ""},
	"zookeeper-3.9.yaml":               {"zookeeper-srvr", "Apache ZooKeeper", "3.9.7", ""},
	"zookeeper-3.8.yaml":               {"zookeeper-srvr", "Apache ZooKeeper", "3.8.8", ""},
	"nats-2.15.yaml":                   {"nats-info", "NATS Server", "2.15.2", ""},
	"nats-2.10.yaml":                   {"nats-info", "NATS Server", "2.10.29", ""},
	"nats-2.15-auth-jetstream.yaml":    {"nats-info", "NATS Server", "2.15.2", ""},
	"rabbitmq-4-amqp.yaml":             {"rabbitmq-connection-start", "RabbitMQ", "4.4.1", ""},
	"rabbitmq-3.13-amqp.yaml":          {"rabbitmq-connection-start", "RabbitMQ", "3.13.7", ""},
	"rabbitmq-4-management.yaml":       {"rabbitmq-management-ui", "RabbitMQ management interface", "", ""},
	"rabbitmq-3.13-management.yaml":    {"rabbitmq-management-ui", "RabbitMQ management interface", "", ""},
	"tomcat-11.0.yaml":                 {"tomcat-error-page", "Apache Tomcat", "11.0.30", ""},
	"tomcat-9.0.yaml":                  {"tomcat-error-page", "Apache Tomcat", "9.0.125", ""},
	"caddy-2.yaml":                     {"caddy-server-header", "Caddy", "", ""},
	"caddy-2.8.yaml":                   {"caddy-server-header", "Caddy", "", ""},
	"haproxy-3.0.yaml":                 {"haproxy-503-page", "HAProxy", "", ""},
	"haproxy-2.8.yaml":                 {"haproxy-503-page", "HAProxy", "", ""},
	"traefik-v3.3-api.yaml":            {"traefik-api-version", "Traefik", "3.3.7", ""},
	"traefik-v2.11-api.yaml":           {"traefik-api-version", "Traefik", "2.11.66", ""},
	// Traefik's ordinary entry point answers like any Go server: the
	// language is named, the product is not.
	"traefik-v3.3-web.yaml":  {"http-go-not-found", "Go net/http server", "", ""},
	"traefik-v2.11-web.yaml": {"http-go-not-found", "Go net/http server", "", ""},
	"squid-ubuntu.yaml":      {"squid-server-header", "Squid", "6.13", ""},
	"jetty-12.0.yaml":        {"jetty-server-header", "Eclipse Jetty", "12.0.42", ""},
	"jetty-9.4.yaml":         {"jetty-server-header", "Eclipse Jetty", "9.4.58", ""},
	"uvicorn-0.34.0.yaml":    {"uvicorn-server-header", "uvicorn", "", ""},
	"uvicorn-0.30.6.yaml":    {"uvicorn-server-header", "uvicorn", "", ""},
	"gunicorn-23.0.0.yaml":   {"gunicorn-server-header", "gunicorn", "", ""},
	"gunicorn-20.1.0.yaml":   {"gunicorn-server-header", "gunicorn", "", ""},
	"grafana-11.4.0.yaml":    {"grafana-api-health", "Grafana", "11.4.0", ""},
	"grafana-10.4.0.yaml":    {"grafana-api-health", "Grafana", "10.4.0", ""},
	"consul-1.20.yaml":       {"consul-agent-version", "HashiCorp Consul", "1.20.6", ""},
	"consul-1.15.yaml":       {"consul-api-not-found", "HashiCorp Consul", "", ""},
	"vault-1.18.yaml":        {"vault-sys-health", "HashiCorp Vault", "1.18.5", ""},
	"vault-1.13.yaml":        {"vault-sys-health", "HashiCorp Vault", "1.13.13", ""},
	// Unconfigured Gitea shows only its installer: product, no version.
	"gitea-1.22.yaml":                  {"gitea-cookie", "Gitea", "", ""},
	"gitea-1.21.yaml":                  {"gitea-cookie", "Gitea", "", ""},
	"neo4j-5-http.yaml":                {"neo4j-http-discovery", "Neo4j (community edition)", "5.26.35", ""},
	"neo4j-5-bolt.yaml":                {"neo4j-bolt-hello", "Neo4j", "5.26.35", ""},
	"elasticsearch-8.17.yaml":          {"elasticsearch-root", "Elasticsearch", "8.17.0", ""},
	"elasticsearch-8.17-security.yaml": {"elasticsearch-security-401", "Elasticsearch", "", ""},
	"kafka-3.9.0.yaml":                 {"kafka-apiversions", "Apache Kafka or a Kafka-compatible broker", "", ""},
	"kafka-4.1.1.yaml":                 {"kafka-apiversions", "Apache Kafka or a Kafka-compatible broker", "", ""},
	"lighttpd-alpine-3.20.yaml":        {"lighttpd-server-header", "lighttpd", "1.4.85", ""},
	"lighttpd-alpine-3.19.yaml":        {"lighttpd-server-header", "lighttpd", "1.4.85", ""},
	"dropbear-alpine-3.20.yaml":        {"dropbear-banner", "Dropbear SSH", "2024.85", ""},
	"dropbear-alpine-3.19.yaml":        {"dropbear-banner", "Dropbear SSH", "2022.83", ""},
	"openldap-alpine-3.20.yaml":        {"openldap-rootdse", "OpenLDAP", "", ""},
	"openldap-alpine-3.19.yaml":        {"openldap-rootdse", "OpenLDAP", "", ""},
	"samba-alpine-3.20.yaml":           {"smb-dialect-3.1.1", "SMB server (dialect 3.1.1)", "", ""},
	"redis-7-alpine-tls.yaml":          {"redis-info", "Redis", "7.4.11", "Linux"},
	"dovecot-2.4-imap.yaml":            {"dovecot-imap-greeting", "Dovecot", "", ""},
	"dovecot-2.4-imaps.yaml":           {"dovecot-imap-greeting", "Dovecot", "", ""},
	"coredns-1.12.0.yaml":              {"coredns-version-bind", "CoreDNS", "1.12.0", ""},
	"coredns-1.11.4.yaml":              {"coredns-version-bind", "CoreDNS", "1.11.4", ""},
	"coredns-1.12.0-default.yaml":      {"dns-response", "DNS server", "", ""},
	"bind9-9.20.yaml":                  {"bind-version-bind", "ISC BIND", "9.20.31", ""},
	"express-4.21.2.yaml":              {"express-powered-by", "Express", "", ""},
	"express-5.1.0.yaml":               {"express-powered-by", "Express", "", ""},
	// X-Powered-By off: named from the default not-found page, on GET /
	// (anonymous) or on an HTTP follow-up (root). Connect writes the same.
	"express-4.21.2-anonymous.yaml": {"express-default-not-found", "Express", "", ""},
	"express-5.1.0-anonymous.yaml":  {"express-default-not-found", "Express", "", ""},
	"express-4.21.2-root.yaml":      {"express-default-not-found", "Express", "", ""},
	"express-5.1.0-root.yaml":       {"express-default-not-found", "Express", "", ""},
	"connect-3.7.0.yaml":            {"express-default-not-found", "Express", "", ""},
	"envoy-1.32.yaml":               {"envoy-server-header", "Envoy", "", ""},
	"gitea-1.22-installed.yaml":     {"gitea-api-version", "Gitea", "1.22.6", ""},
	"gitea-1.21-installed.yaml":     {"gitea-api-version", "Gitea", "1.21.11", ""},
	"vsftpd-alpine-3.20.yaml":       {"vsftpd-banner", "vsftpd", "3.0.5", ""},
	"vsftpd-alpine-3.19.yaml":       {"vsftpd-banner", "vsftpd", "3.0.5", ""},
	"tigervnc-alpine-3.20.yaml":     {"rfb-protocol-version", "VNC server (RFB 003.008)", "", ""},
	"postfix-alpine-3.20.yaml":      {"postfix-greeting", "Postfix", "", ""},
	"postfix-alpine-3.19.yaml":      {"postfix-greeting", "Postfix", "", ""},
	"juice-shop-20.5.0.yaml":        {"juice-shop-version", "OWASP Juice Shop", "20.5.0", ""},
	"juice-shop-19.2.1.yaml":        {"juice-shop-version", "OWASP Juice Shop", "19.2.1", ""},
	"prometheus-3.0.1.yaml":         {"prometheus-buildinfo", "Prometheus", "3.0.1", ""},
	"prometheus-2.55.1.yaml":        {"prometheus-buildinfo", "Prometheus", "2.55.1", ""},
	"portainer-2.21.5.yaml":         {"portainer-system-status", "Portainer", "2.21.5", ""},
	"portainer-2.19.5.yaml":         {"portainer-system-status", "Portainer", "2.19.5", ""},
	"distribution-2.8.3.yaml":       {"registry-api-v2", "Container image registry", "", ""},
	"distribution-2.8.3-auth.yaml":  {"registry-api-v2", "Container image registry", "", ""},
	"distribution-3.1.4.yaml":       {"registry-api-v2", "Container image registry", "", ""},
	"distribution-3.1.4-auth.yaml":  {"registry-api-v2", "Container image registry", "", ""},
	"minio-2025-09-07-api.yaml":     {"minio-server-header", "MinIO", "", ""},
	"minio-2025-09-07-console.yaml": {"minio-console-server-header", "MinIO Console", "", ""},
	"jenkins-2.479.3.yaml":          {"jenkins-version-header", "Jenkins", "2.479.3", ""},
	"jenkins-2.440.3.yaml":          {"jenkins-version-header", "Jenkins", "2.440.3", ""},
	"dovecot-2.4-pop3.yaml":         {"dovecot-pop3-greeting", "Dovecot", "", ""},
	// Services asked over UDP.
	"coredns-1.12.0-udp.yaml":         {"coredns-version-bind-udp", "CoreDNS", "1.12.0", ""},
	"bind9-9.20-udp.yaml":             {"bind-version-bind-udp", "ISC BIND", "9.20.32", ""},
	"dnsmasq-alpine-3.20-udp.yaml":    {"dnsmasq-version-bind-udp", "dnsmasq", "2.90", ""},
	"memcached-1.6-alpine-udp.yaml":   {"memcached-version-udp", "memcached", "1.6.47", ""},
	"coturn-4.6.3-udp.yaml":           {"coturn-software-udp", "coturn", "4.6.3", ""},
	"chrony-alpine-3.20-udp.yaml":     {"ntp-server-reply-udp", "NTP server", "", ""},
	"ntpsec-alpine-3.20-udp.yaml":     {"ntp-server-reply-udp", "NTP server", "", ""},
	"net-snmp-alpine-3.20-udp.yaml":   {"net-snmp-system-linux-udp", "Net-SNMP", "", "Linux"},
	"samba-nmbd-alpine-3.20-udp.yaml": {"nbns-node-status-udp", "NetBIOS name service", "", ""},
	"miniupnpd-alpine-3.20-udp.yaml":  {"miniupnpd-server-header-udp", "MiniUPnPd", "2.3.3", ""},
	"avahi-alpine-3.20-udp.yaml":      {"mdns-service-enumeration-udp", "Multicast DNS responder", "", ""},
	"strongswan-alpine-3.20-udp.yaml": {"ikev2-sa-init-response-udp", "IKEv2 responder", "", ""},
	"tftp-hpa-alpine-3.20-udp.yaml":   {"tftp-error-udp", "TFTP server", "", ""},
	"samba-ad-dc-debian-13-88.yaml":   {"kerberos-kdc-error", "Kerberos KDC", "", ""},
	"samba-ad-dc-debian-13-135.yaml":  {"msrpc-epm-bind-ack", "MSRPC endpoint mapper", "", ""},
	"samba-ad-dc-debian-13-389.yaml":  {"samba-ad-rootdse", "Samba", "", ""},
	"samba-ad-dc-debian-13-445.yaml":  {"smb-dialect-3.1.1", "SMB server (dialect 3.1.1)", "", ""},
	"samba-ad-dc-debian-13-464.yaml":  {"kpasswd-error-reply", "Kerberos password change service", "", ""},
	// Port 139: the session response names an SMB server; the detail
	// stage then reads the rest of the answer as port 445's
	// (observation_answers_test.go, TestNetBIOSAnswersReadAsPort445).
	"samba-alpine-3.20-139.yaml":     {"smb-over-netbios", "SMB server", "", ""},
	"samba-ad-dc-debian-13-139.yaml": {"smb-over-netbios", "SMB server", "", ""},
	// The domain controller's services over UDP, and SNMP agents on ports
	// no request is written for, found by the off-port requests.
	"samba-ad-dc-debian-13-88-udp.yaml":  {"kerberos-kdc-error-udp", "Kerberos KDC", "", ""},
	"samba-ad-dc-debian-13-389-udp.yaml": {"samba-ad-rootdse-udp", "Samba", "", ""},
	"samba-ad-dc-debian-13-464-udp.yaml": {"kpasswd-error-reply-udp", "Kerberos password change service", "", ""},
	"net-snmp-alpine-3.20-udp-1161.yaml": {"net-snmp-system-linux-udp", "Net-SNMP", "", "Linux"},
	"conpot-snmp-16100-udp.yaml":         {"converted-snmp-siemens-1-snmp-agent-13", "Siemens S7-200 SNMP agent", "", "Microsoft Windows"},
}

// TestObservationsReplay replays every stored observation through the
// matcher, in the order the answers arrived, and checks the result.
func TestObservationsReplay(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join("observations", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no observations found: %v", err)
	}
	for _, path := range files {
		name := filepath.Base(path)
		want, ok := expected[name]
		if !ok {
			t.Errorf("%s has no expectation in observations_test.go", name)
			continue
		}
		got, err := replay(d, path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.ID != want.id || got.Product != want.product || got.Version != want.version || got.OS != want.os {
			t.Errorf("%s: got %s %q %q os %q, want %s %q %q os %q",
				name, got.ID, got.Product, got.Version, got.OS, want.id, want.product, want.version, want.os)
		}
	}
	if len(files) != len(expected) {
		t.Errorf("%d observation files but %d expectations", len(files), len(expected))
	}
}

// readObservation loads one observation file.
func readObservation(path string) (storedObservation, error) {
	var obs storedObservation
	raw, err := os.ReadFile(path)
	if err != nil {
		return obs, err
	}
	return obs, yaml.Unmarshal(raw, &obs)
}

// replay returns the identification the scanner would reach, preferring
// matches the same way the scanner does (scan.Better).
func replay(d *fingerprint.DB, path string) (fingerprint.Result, error) {
	obs, err := readObservation(path)
	if err != nil {
		return fingerprint.Result{}, err
	}
	var best *fingerprint.Result
	for _, a := range obs.Answers {
		data, err := output.Unquote(a.Data)
		if err != nil {
			return fingerprint.Result{}, err
		}
		m, ok := d.Match(a.Probe, data)
		if !ok {
			continue
		}
		if scan.Better(best, m) {
			best = &m
		}
	}
	if best == nil {
		return fingerprint.Result{}, nil
	}
	return *best, nil
}
