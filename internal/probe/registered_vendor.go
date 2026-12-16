package probe

// vendorDefault is a TCP port that a product's own documentation states
// as the product's default, where IANA registers the port to something
// else or to nothing.
type vendorDefault struct {
	// Port is the default port.
	Port int
	// Name is the service name RaadMap reports as its guess.
	Name string
	// Source is the vendor's document that states the default.
	Source string
}

// Vendor documents the defaults below were read from, each checked on
// 2026-12-15.
const (
	docElasticsearch = "https://www.elastic.co/guide/en/elasticsearch/reference/current/modules-network.html"
	docKibana        = "https://www.elastic.co/guide/en/kibana/current/settings.html"
	docKubernetes    = "https://kubernetes.io/docs/reference/networking/ports-and-protocols/"
	docRabbitMQ      = "https://www.rabbitmq.com/docs/networking"
	docConsul        = "https://developer.hashicorp.com/consul/docs/reference/architecture/ports"
	docVault         = "https://developer.hashicorp.com/vault/docs/configuration/listener/tcp"
	docMongoDB       = "https://www.mongodb.com/docs/manual/reference/default-mongodb-port/"
	docCassandra     = "https://cassandra.apache.org/doc/latest/cassandra/managing/configuration/cass_yaml_file.html"
	docNATS          = "https://docs.nats.io/running-a-nats-service/configuration"
	docInfluxDB      = "https://docs.influxdata.com/influxdb/v2/reference/config-options/"
	docKafka         = "https://kafka.apache.org/quickstart"
	docZooKeeper     = "https://zookeeper.apache.org/doc/r3.9.3/zookeeperStarted.html"
	docPrometheus    = "https://prometheus.io/docs/prometheus/latest/getting_started/"
)

// vendorDefaults lists the documented defaults, in port order. A port is
// listed only when one widely deployed product documents it; a port that
// several unrelated products share by habit (3000, 5000, 8000, 9000) is
// left to the IANA registration, because naming one product there would be
// a guess about a guess.
var vendorDefaults = []vendorDefault{
	{2181, "zookeeper", docZooKeeper},                   // clientPort in the sample configuration
	{4222, "nats", docNATS},                             // "port", default 4222, client connections
	{5552, "rabbitmq-stream", docRabbitMQ},              // stream protocol clients without TLS
	{5601, "kibana", docKibana},                         // server.port, default 5601
	{6443, "kubernetes-api", docKubernetes},             // Kubernetes API server
	{8086, "influxdb", docInfluxDB},                     // http-bind-address, default :8086
	{8200, "vault", docVault},                           // listener address, default 127.0.0.1:8200
	{8201, "vault-cluster", docVault},                   // cluster_address, default 127.0.0.1:8201
	{8300, "consul-rpc", docConsul},                     // server RPC
	{8301, "consul-serf-lan", docConsul},                // LAN Serf
	{8302, "consul-serf-wan", docConsul},                // WAN Serf
	{8500, "consul-http", docConsul},                    // HTTP API
	{8501, "consul-https", docConsul},                   // HTTPS API
	{8502, "consul-grpc", docConsul},                    // gRPC API
	{8503, "consul-grpc-tls", docConsul},                // gRPC API over TLS
	{8600, "consul-dns", docConsul},                     // DNS interface
	{9042, "cassandra", docCassandra},                   // native_transport_port, default 9042
	{9090, "prometheus", docPrometheus},                 // status page and metrics on localhost:9090
	{9092, "kafka", docKafka},                           // --bootstrap-server localhost:9092
	{9200, "elasticsearch", docElasticsearch},           // http.port, default 9200-9300
	{9300, "elasticsearch-transport", docElasticsearch}, // transport.port, default 9300-9400
	{10250, "kubelet", docKubernetes},                   // Kubelet API
	{10256, "kube-proxy", docKubernetes},                // kube-proxy
	{10257, "kube-controller-manager", docKubernetes},   // kube-controller-manager
	{10259, "kube-scheduler", docKubernetes},            // kube-scheduler
	{15671, "rabbitmq-management-tls", docRabbitMQ},     // HTTP API and management UI with TLS
	{15672, "rabbitmq-management", docRabbitMQ},         // HTTP API and management UI
	{15692, "rabbitmq-prometheus", docRabbitMQ},         // Prometheus metrics
	{25672, "rabbitmq-dist", docRabbitMQ},               // inter-node and CLI tool communication
	{27018, "mongodb-shard", docMongoDB},                // mongod with --shardsvr
	{27019, "mongodb-config", docMongoDB},               // mongod with --configsvr
}
