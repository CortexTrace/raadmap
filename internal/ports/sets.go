package ports

// The named port sets are RaadMap's own selection. They are not derived from
// any other scanner's port-frequency data. Each entry is a port registered
// with IANA for the named service (the IANA Service Name and Transport
// Protocol Port Number Registry, RFC 6335), or, where marked "practice", a
// port that the named product documents as its default even though the IANA
// registration belongs to someone else or does not exist.
//
// top100 is grouped by the job the service does, so a reader can see why
// each port is there. top1000 is top100, then the extra list below, then the
// lowest-numbered System Ports (RFC 6335 section 6, ports 0-1023 reserved for
// well-known services) in ascending order until the set holds 1000 ports.

// knownPort pairs a port with the service that justifies its place in a set.
type knownPort struct {
	Port   int
	Reason string
}

// top100Ports is RaadMap's first-pass set: the services an operator most
// needs to see on an internet-facing or internal host.
var top100Ports = []knownPort{
	// Remote access and administration.
	{22, "ssh"}, {23, "telnet"}, {512, "exec"}, {513, "login"}, {514, "shell"},
	{2222, "practice: alternative SSH port"}, {3389, "ms-wbt-server"},
	{5900, "rfb"}, {5985, "wsman"}, {5986, "wsmans"}, {6000, "x11"},
	// File transfer and sharing.
	{21, "ftp"}, {111, "sunrpc"}, {135, "epmap"}, {139, "netbios-ssn"},
	{445, "microsoft-ds"}, {548, "afpovertcp"}, {873, "rsync"}, {990, "ftps"},
	{2049, "nfs"},
	// Web, including the alternative ports web frameworks document.
	{80, "http"}, {81, "practice: alternative HTTP"}, {443, "https"},
	{3000, "practice: web development servers"}, {4443, "practice: alternative HTTPS"},
	{5000, "practice: web development servers"}, {7001, "practice: Java application servers"},
	{8000, "practice: alternative HTTP"}, {8008, "http-alt"}, {8009, "practice: AJP connector"},
	{8080, "http-alt"}, {8081, "practice: alternative HTTP"}, {8088, "radan-http"},
	{8443, "practice: alternative HTTPS"}, {8888, "practice: alternative HTTP"},
	{9000, "practice: alternative HTTP"}, {9090, "websm"}, {9443, "practice: alternative HTTPS"},
	{10000, "practice: web administration panels"},
	// Mail.
	{25, "smtp"}, {110, "pop3"}, {143, "imap"}, {465, "submissions"},
	{587, "submission"}, {993, "imaps"}, {995, "pop3s"},
	// Naming, directory and authentication.
	{53, "domain"}, {88, "kerberos"}, {389, "ldap"}, {464, "kpasswd"},
	{636, "ldaps"}, {3268, "msft-gc"}, {3269, "msft-gc-ssl"},
	// Databases, caches and search.
	{1433, "ms-sql-s"}, {1521, "practice: Oracle listener"}, {3306, "mysql"},
	{5432, "postgresql"}, {5984, "couchdb"}, {6379, "redis"},
	{7000, "practice: Cassandra inter-node"}, {8086, "practice: InfluxDB HTTP API"},
	{9042, "practice: Cassandra native protocol"}, {9200, "practice: Elasticsearch HTTP"},
	{11211, "memcache"}, {27017, "mongodb"}, {50000, "practice: Db2 and SAP services"},
	// Messaging, streaming and IoT.
	{1883, "mqtt"}, {4222, "practice: NATS client"}, {5222, "xmpp-client"},
	{5269, "xmpp-server"}, {5671, "amqps"}, {5672, "amqp"}, {6667, "ircu"},
	{8883, "secure-mqtt"}, {9092, "practice: Kafka broker"},
	{15672, "practice: RabbitMQ management"}, {61616, "practice: ActiveMQ OpenWire"},
	// Infrastructure, orchestration and monitoring.
	{179, "bgp"}, {2181, "practice: ZooKeeper client"}, {2375, "docker"},
	{2376, "docker-s"}, {2379, "etcd-client"}, {5601, "practice: Kibana"},
	{6443, "practice: Kubernetes API server"}, {8500, "practice: Consul HTTP API"},
	{9100, "practice: printer raw port and metrics exporters"}, {9418, "git"},
	{10250, "practice: Kubernetes kubelet"},
	// Printing, media and voice.
	{515, "printer"}, {554, "rtsp"}, {631, "ipp"}, {5060, "sip"}, {5061, "sips"},
	// Proxies, tunnels and legacy information services.
	{79, "finger"}, {113, "ident"}, {119, "nntp"}, {1080, "socks"},
	{1194, "openvpn"}, {1723, "pptp"}, {3128, "practice: web proxy caches"},
}

// top1000Extra adds well-known registered services and documented product
// defaults that sit above the System Port range.
var top1000Extra = []knownPort{
	{1099, "rmiregistry"}, {1352, "lotusnote"}, {1414, "ibm-mqseries"}, {1434, "ms-sql-m"},
	{1701, "l2f"}, {1720, "h323hostcall"}, {1900, "ssdp"}, {2000, "cisco-sccp"},
	{2082, "practice: hosting control panel"}, {2083, "practice: hosting control panel TLS"},
	{2086, "practice: hosting control panel"}, {2087, "practice: hosting control panel TLS"},
	{2095, "practice: hosted webmail"}, {2096, "practice: hosted webmail TLS"},
	{2121, "practice: alternative FTP"}, {2380, "etcd-server"}, {2483, "ttc"}, {2484, "ttc-ssl"},
	{3260, "iscsi-target"}, {3299, "practice: SAP router"}, {3478, "stun"}, {3690, "svn"},
	{4000, "practice: web development servers"}, {4369, "epmd"}, {4444, "practice: alternative listeners"},
	{4505, "practice: Salt publisher"}, {4506, "practice: Salt request server"},
	{4848, "appserv-http"}, {5001, "commplex-link"}, {5038, "practice: telephony manager interface"},
	{5044, "practice: log shipper input"}, {5050, "mmcc"}, {5353, "mdns"}, {5555, "practice: Android debug bridge"},
	{5631, "pcanywheredata"}, {5666, "practice: monitoring agent"}, {5800, "practice: VNC over HTTP"},
	{5901, "practice: VNC display 1"}, {6001, "practice: X11 display 1"}, {6080, "practice: browser VNC proxy"},
	{6346, "gnutella-svc"}, {6514, "syslog-tls"}, {6566, "sane-port"}, {6697, "ircs-u"},
	{7070, "arcp"}, {7077, "practice: Spark master"}, {7443, "practice: alternative HTTPS"},
	{7474, "practice: Neo4j HTTP"}, {7687, "practice: Neo4j Bolt"}, {8001, "practice: alternative HTTP"},
	{8010, "practice: alternative HTTP"}, {8020, "practice: HDFS name node"}, {8069, "practice: ERP web client"},
	{8082, "practice: alternative HTTP"}, {8083, "practice: alternative HTTP"}, {8084, "practice: alternative HTTP"},
	{8085, "practice: alternative HTTP"}, {8089, "practice: log platform management"}, {8090, "practice: alternative HTTP"},
	{8091, "practice: Couchbase web console"}, {8123, "practice: home automation hub"}, {8161, "practice: ActiveMQ console"},
	{8180, "practice: alternative HTTP"}, {8181, "practice: alternative HTTP"}, {8200, "practice: secrets vault API"},
	{8222, "practice: NATS monitoring"}, {8300, "practice: Consul server RPC"}, {8301, "practice: Consul LAN gossip"},
	{8333, "practice: Bitcoin peer"}, {8444, "practice: alternative HTTPS"}, {8545, "practice: Ethereum JSON-RPC"},
	{8649, "practice: Ganglia monitor"}, {8800, "sunwebadmin"}, {8880, "cddbp-alt"},
	{8983, "practice: Solr"}, {9001, "practice: alternative HTTP"}, {9043, "practice: Java application server TLS"},
	{9060, "practice: Java application server admin"}, {9080, "practice: Java application server HTTP"},
	{9091, "practice: alternative HTTP"}, {9093, "practice: alert manager"}, {9101, "bacula-dir"},
	{9102, "bacula-fd"}, {9103, "bacula-sd"}, {9300, "practice: Elasticsearch transport"},
	{9999, "distinct"}, {10050, "zabbix-agent"}, {10051, "zabbix-trapper"}, {10443, "practice: alternative HTTPS"},
	{20000, "dnp"}, {25565, "practice: game server"}, {27018, "practice: MongoDB shard"},
	{32400, "practice: media server"}, {50070, "practice: HDFS web interface"},
}

// systemPortCeiling is the last port in the IANA System Port range.
const systemPortCeiling = 1023

// top100Size and top1000Size are the sizes the named sets must have.
const (
	top100Size  = 100
	top1000Size = 1000
)
