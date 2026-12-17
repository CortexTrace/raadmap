# powershell completion for raadmap and raad.
# Generated from RaadMap's option table by "raadmap completion powershell". Do not edit by hand.
Register-ArgumentCompleter -Native -CommandName 'raadmap', 'raad' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $options = @(
        @{ Name = '--targets'; Tip = 'Targets, separated by commas: host names, addresses, ranges (127.0.0.1-4, 127.0.0.1-127.0.0.4) and CIDR blocks, IPv4 or IPv6' }
        @{ Name = '-iL'; Tip = 'Read more targets from FILE, separated by spaces, commas or new lines; "#" starts a comment' }
        @{ Name = '--targets-file'; Tip = 'Read more targets from FILE, separated by spaces, commas or new lines; "#" starts a comment' }
        @{ Name = '--exclude'; Tip = 'Never connect to these addresses, written like targets' }
        @{ Name = '--exclude-file'; Tip = 'Read addresses never to connect to from FILE, in the format of -targets-file' }
        @{ Name = '--excludefile'; Tip = 'Read addresses never to connect to from FILE, in the format of -targets-file' }
        @{ Name = '--max-targets'; Tip = 'Refuse to start when the targets expand to more than N addresses, so a slip such as /8 for /28 stops with a message' }
        @{ Name = '-6'; Tip = 'Use only IPv6: names resolve to their IPv6 addresses and an IPv4 target is refused' }
        @{ Name = '--ipv6'; Tip = 'Use only IPv6: names resolve to their IPv6 addresses and an IPv4 target is refused' }
        @{ Name = '-4'; Tip = 'Use only IPv4: names resolve to their IPv4 addresses and an IPv6 target is refused' }
        @{ Name = '--ipv4'; Tip = 'Use only IPv4: names resolve to their IPv4 addresses and an IPv6 target is refused' }
        @{ Name = '-sL'; Tip = 'List the addresses the targets expand to and stop' }
        @{ Name = '--list-targets'; Tip = 'List the addresses the targets expand to and stop' }
        @{ Name = '-p'; Tip = 'Ports to scan: numbers, ranges and named sets separated by commas (22,80,8000-8100)' }
        @{ Name = '--ports'; Tip = 'Ports to scan: numbers, ranges and named sets separated by commas (22,80,8000-8100)' }
        @{ Name = '--top-ports'; Tip = 'Scan the N most common ports, by RaadMap''s own ranking, of each transport scanned' }
        @{ Name = '-F'; Tip = 'Scan the fast set: the 100 most common ports of each transport scanned' }
        @{ Name = '--fast'; Tip = 'Scan the fast set: the 100 most common ports of each transport scanned' }
        @{ Name = '--exclude-ports'; Tip = 'Never send to these ports, written like -ports' }
        @{ Name = '-r'; Tip = 'Take ports in ascending order' }
        @{ Name = '--in-order'; Tip = 'Take ports in ascending order' }
        @{ Name = '-Pn'; Tip = 'Scan every target without first checking that it answers' }
        @{ Name = '-P0'; Tip = 'Scan every target without first checking that it answers' }
        @{ Name = '-PN'; Tip = 'Scan every target without first checking that it answers' }
        @{ Name = '--skip-discovery'; Tip = 'Scan every target without first checking that it answers' }
        @{ Name = '-sn'; Tip = 'Find which hosts are up and stop: no port is scanned' }
        @{ Name = '-sP'; Tip = 'Find which hosts are up and stop: no port is scanned' }
        @{ Name = '--discovery-only'; Tip = 'Find which hosts are up and stop: no port is scanned' }
        @{ Name = '--discovery-ports'; Tip = 'Ports host discovery connects to' }
        @{ Name = '-PS'; Tip = 'The same as -discovery-ports, with the list joined on (-PS22,443); alone it keeps the default ports' }
        @{ Name = '-PA'; Tip = 'Find hosts by sending each port a TCP ACK (-PA80,443); alone it uses port 80' }
        @{ Name = '-PU'; Tip = 'Find hosts by sending each UDP port a datagram (-PU53,161): the request written for the port, or an empty one; alone it uses port 33434, which IANA registers for tracing routes and almost nothing listens on' }
        @{ Name = '-PY'; Tip = 'Find hosts by sending each port an SCTP INIT (-PY3868); alone it uses port 80' }
        @{ Name = '-PP'; Tip = 'Find hosts by an ICMP timestamp request, which some hosts that filter echo requests still answer' }
        @{ Name = '--discovery-timestamp'; Tip = 'Find hosts by an ICMP timestamp request, which some hosts that filter echo requests still answer' }
        @{ Name = '-PM'; Tip = 'Find hosts by an ICMP address mask request (RFC 950)' }
        @{ Name = '--discovery-mask'; Tip = 'Find hosts by an ICMP address mask request (RFC 950)' }
        @{ Name = '--local-network'; Tip = 'Find the devices on the networks this machine is directly attached to and stop: no port is scanned' }
        @{ Name = '-PR'; Tip = 'Find hosts on attached networks through the neighbour table: each address is sent one empty datagram, and the hardware address the operating system then resolves shows the device' }
        @{ Name = '--discovery-neighbours'; Tip = 'Find hosts on attached networks through the neighbour table: each address is sent one empty datagram, and the hardware address the operating system then resolves shows the device' }
        @{ Name = '-PE'; Tip = 'Find hosts by an ICMP echo request' }
        @{ Name = '--discovery-echo'; Tip = 'Find hosts by an ICMP echo request' }
        @{ Name = '-e'; Tip = 'Keep local network discovery to the network of the interface NAME, as the system names it: en0 or eth0, say, and lo0 or lo for the loopback interface' }
        @{ Name = '--interface'; Tip = 'Keep local network discovery to the network of the interface NAME, as the system names it: en0 or eth0, say, and lo0 or lo for the loopback interface' }
        @{ Name = '--discovery-passes'; Tip = 'How many times local network discovery goes over the addresses that have not answered' }
        @{ Name = '-n'; Tip = 'Never look up the names addresses resolve back to' }
        @{ Name = '--no-reverse'; Tip = 'Never look up the names addresses resolve back to' }
        @{ Name = '-R'; Tip = 'Look up the name of every target address, not only of hosts that are up' }
        @{ Name = '--reverse-always'; Tip = 'Look up the name of every target address, not only of hosts that are up' }
        @{ Name = '--system-dns'; Tip = 'Resolve names with the operating system''s resolver' }
        @{ Name = '--dns-servers'; Tip = 'Resolve names through these DNS servers instead of the operating system''s resolver: the host names given as targets and exclusions, and the names addresses resolve back to' }
        @{ Name = '--reverse-timeout'; Tip = 'Longest wait for one reverse name lookup' }
        @{ Name = '-sT'; Tip = 'Scan TCP ports by opening an ordinary connection to each, which needs no special privileges' }
        @{ Name = '--connect'; Tip = 'Scan TCP ports by opening an ordinary connection to each, which needs no special privileges' }
        @{ Name = '-sS'; Tip = 'Scan TCP ports half-open: send each port the first segment of a connection (a SYN) and read the answer, without completing the connection' }
        @{ Name = '--syn'; Tip = 'Scan TCP ports half-open: send each port the first segment of a connection (a SYN) and read the answer, without completing the connection' }
        @{ Name = '-sA'; Tip = 'Send each TCP port a segment that acknowledges data no connection sent (an ACK) and read the answer' }
        @{ Name = '--ack'; Tip = 'Send each TCP port a segment that acknowledges data no connection sent (an ACK) and read the answer' }
        @{ Name = '-sW'; Tip = 'Send the ACK of -sA and read the receive window of the reset that answers' }
        @{ Name = '--window'; Tip = 'Send the ACK of -sA and read the receive window of the reset that answers' }
        @{ Name = '-sM'; Tip = 'Send each TCP port a segment with FIN and ACK set' }
        @{ Name = '--fin-ack'; Tip = 'Send each TCP port a segment with FIN and ACK set' }
        @{ Name = '-sY'; Tip = 'Scan SCTP ports by sending each an INIT, the first chunk of an association, and reading the answer (RFC 9260): an INIT-ACK means open, an ABORT closed, no answer after the retries or an ICMP unreachable report filtered' }
        @{ Name = '--sctp'; Tip = 'Scan SCTP ports by sending each an INIT, the first chunk of an association, and reading the answer (RFC 9260): an INIT-ACK means open, an ABORT closed, no answer after the retries or an ICMP unreachable report filtered' }
        @{ Name = '-sO'; Tip = 'Find which protocols on top of IP a host speaks, by protocol number' }
        @{ Name = '--ip-protocols'; Tip = 'Find which protocols on top of IP a host speaks, by protocol number' }
        @{ Name = '--traceroute'; Tip = 'After the scan, trace the route to each host that is up, hop by hop: a probe leaves with a time to live of one, then two and so on, each router where it runs out answers, and the host itself answers last' }
        @{ Name = '-sU'; Tip = 'Scan UDP ports, with ordinary sockets that need no special privileges' }
        @{ Name = '--udp'; Tip = 'Scan UDP ports, with ordinary sockets that need no special privileges' }
        @{ Name = '-sV'; Tip = 'Identify the service, product and version behind each open port; -identify=false reports open ports only' }
        @{ Name = '--identify'; Tip = 'Identify the service, product and version behind each open port; -identify=false reports open ports only' }
        @{ Name = '--depth'; Tip = 'How far identification goes on each port: light (at most 5s a port), standard (stop at the first match) or full (send every probe, so a later answer can add a version an earlier one lacked)' }
        @{ Name = '--version-light'; Tip = 'The same as -depth light' }
        @{ Name = '--version-all'; Tip = 'The same as -depth full' }
        @{ Name = '--version-intensity'; Tip = 'Depth on the 0 to 9 scale other tools use' }
        @{ Name = '-A'; Tip = 'Turn on every kind of detail RaadMap has: identification at full depth and the reason for each port''s state' }
        @{ Name = '--all-detail'; Tip = 'Turn on every kind of detail RaadMap has: identification at full depth and the reason for each port''s state' }
        @{ Name = '--no-capability-questions'; Tip = 'Send nothing on a connection a server opened with a greeting' }
        @{ Name = '--probe-fragile-ports'; Tip = 'Send every probe to the ports industrial controllers and raw printers use (Modbus 502, S7 102, DNP3 20000, EtherNet/IP 44818, printing 9100 to 9107, BACnet/IP 47808 over UDP and the others listed in RESPONSIBLE_USE.md)' }
        @{ Name = '--version-trace'; Tip = 'Show on standard error, as it happens, every request identification sends to an open port and the answer it reads: the probe, the number of bytes and the first 64 of them, with every byte that does not print written as an escape' }
        @{ Name = '--user-agent'; Tip = 'User-Agent sent with HTTP probes' }
        @{ Name = '--db'; Tip = 'Load fingerprints from the directory DIR instead of the database built into the program' }
        @{ Name = '--unprivileged'; Tip = 'Run without special privileges' }
        @{ Name = '-T'; Tip = 'Timing template: one number that sets rate, connections in flight, time limits and retries together, from 0 (slowest) to 5 (fastest)' }
        @{ Name = '--timing'; Tip = 'Timing template: one number that sets rate, connections in flight, time limits and retries together, from 0 (slowest) to 5 (fastest)' }
        @{ Name = '--rate'; Tip = 'Most new connections a second, service probes included (ceiling 10000)' }
        @{ Name = '--max-rate'; Tip = 'Most new connections a second, service probes included (ceiling 10000)' }
        @{ Name = '--min-rate'; Tip = 'Never slow below N connections a second, even when connections stop being answered' }
        @{ Name = '--scan-delay'; Tip = 'Leave at least TIME between the starts of two connections' }
        @{ Name = '--max-scan-delay'; Tip = 'Never let the pace fall below one connection every TIME' }
        @{ Name = '--concurrency'; Tip = 'Most connection attempts in flight at once' }
        @{ Name = '--max-parallelism'; Tip = 'Most connection attempts in flight at once' }
        @{ Name = '--min-concurrency'; Tip = 'Allow at least N connection attempts in flight, raising -concurrency if it is lower' }
        @{ Name = '--min-parallelism'; Tip = 'Allow at least N connection attempts in flight, raising -concurrency if it is lower' }
        @{ Name = '--identify-concurrency'; Tip = 'Most services identified at once' }
        @{ Name = '--timeout'; Tip = 'Longest wait for a port to answer' }
        @{ Name = '--max-rtt-timeout'; Tip = 'Longest wait for a port to answer' }
        @{ Name = '--initial-rtt-timeout'; Tip = 'Wait TIME for a port of a host that has not answered yet' }
        @{ Name = '--min-rtt-timeout'; Tip = 'Never wait less than TIME for a port, however quickly its host answers (see -initial-rtt-timeout)' }
        @{ Name = '--retries'; Tip = 'Try a silent port N more times before calling it filtered' }
        @{ Name = '--max-retries'; Tip = 'Try a silent port N more times before calling it filtered' }
        @{ Name = '--retry-sample'; Tip = 'In each retry round, try N of a host''s silent ports first, each waited for the whole -timeout; when none answers, settle the rest without retrying them (a TCP port as filtered), except that one never yet waited for the whole -timeout first gets one try that waits that long' }
        @{ Name = '--host-timeout'; Tip = 'Give up on a host TIME after its first connection attempt' }
        @{ Name = '--probe-timeout'; Tip = 'Time allowed for each service probe''s conversation' }
        @{ Name = '--greeting-wait'; Tip = 'How long to wait for a service that speaks first' }
        @{ Name = '--port-budget'; Tip = 'Most time spent identifying one port' }
        @{ Name = '--host-group'; Tip = 'Scan N hosts side by side, taking each port across all of them before the next port, so consecutive connections go to different hosts' }
        @{ Name = '--max-hostgroup'; Tip = 'Scan N hosts side by side, taking each port across all of them before the next port, so consecutive connections go to different hosts' }
        @{ Name = '--min-hostgroup'; Tip = 'Scan at least N hosts side by side, raising -host-group if it is lower' }
        @{ Name = '-oN'; Tip = 'Write the readable report to FILE ("-" for standard output)' }
        @{ Name = '--output-text'; Tip = 'Write the readable report to FILE ("-" for standard output)' }
        @{ Name = '-oX'; Tip = 'Write the XML report to FILE ("-" for standard output)' }
        @{ Name = '--output-xml'; Tip = 'Write the XML report to FILE ("-" for standard output)' }
        @{ Name = '-oG'; Tip = 'Write the line form to FILE ("-" for standard output): for each host a status line, then one line with its ports' }
        @{ Name = '--output-grep'; Tip = 'Write the line form to FILE ("-" for standard output): for each host a status line, then one line with its ports' }
        @{ Name = '-oJ'; Tip = 'Write JSON lines to FILE ("-" for standard output): one object for each reported port, then one for each host' }
        @{ Name = '-o'; Tip = 'Write JSON lines to FILE ("-" for standard output): one object for each reported port, then one for each host' }
        @{ Name = '--output-jsonl'; Tip = 'Write JSON lines to FILE ("-" for standard output): one object for each reported port, then one for each host' }
        @{ Name = '-oH'; Tip = 'Write the HTML report to FILE ("-" for standard output): one page for a browser, with nothing to fetch, that shows every host, port, service and vulnerability' }
        @{ Name = '--output-html'; Tip = 'Write the HTML report to FILE ("-" for standard output): one page for a browser, with nothing to fetch, that shows every host, port, service and vulnerability' }
        @{ Name = '-oA'; Tip = 'Write every format at once: BASE.txt, BASE.xml, BASE.grep, BASE.jsonl and BASE.html' }
        @{ Name = '--output-all'; Tip = 'Write every format at once: BASE.txt, BASE.xml, BASE.grep, BASE.jsonl and BASE.html' }
        @{ Name = '--append-output'; Tip = 'Add to the results files named instead of replacing them' }
        @{ Name = '--resume'; Tip = 'Continue a scan that was stopped, from the JSON lines (-oJ) it wrote' }
        @{ Name = '--stylesheet'; Tip = 'Name an XSL stylesheet in the XML report: a path or a URL from which a reader, a browser for one, loads the rules that show the report as a page' }
        @{ Name = '--webxml'; Tip = 'The same as -stylesheet with the address of RaadMap''s own stylesheet on the web, in the project''s repository (docs/REFERENCE.md gives the address in full)' }
        @{ Name = '--no-stylesheet'; Tip = 'Name no stylesheet in the XML report' }
        @{ Name = '--open'; Tip = 'Report open ports only' }
        @{ Name = '--show-closed'; Tip = 'Report each closed port as well, with the reason' }
        @{ Name = '--show-filtered'; Tip = 'Report each filtered port as well, with the reason' }
        @{ Name = '--show-all'; Tip = 'Report every port in every state: -show-closed and -show-filtered together' }
        @{ Name = '--no-vuln'; Tip = 'Leave product identifiers and vulnerabilities out of the results' }
        @{ Name = '--vuln-limit'; Tip = 'List at most N vulnerabilities for one port, in the readable report, the JSON lines, the XML and the HTML report' }
        @{ Name = '--reason'; Tip = 'Add a REASON column to the readable report, saying why each port is in its state, and say what shows that each host is up' }
        @{ Name = '--color'; Tip = 'Say when the screen is coloured: auto, always or never' }
        @{ Name = '--colour'; Tip = 'Say when the screen is coloured: auto, always or never' }
        @{ Name = '--packet-trace'; Tip = 'Print a line on standard error for every packet of the scan' }
        @{ Name = '-v'; Tip = 'Say more' }
        @{ Name = '--verbose'; Tip = 'Say more' }
        @{ Name = '-d'; Tip = 'The same as -vvv' }
        @{ Name = '--debug'; Tip = 'The same as -vvv' }
        @{ Name = '-q'; Tip = 'Print nothing on standard error but errors: no notes, no progress and no closing remarks' }
        @{ Name = '--quiet'; Tip = 'Print nothing on standard error but errors: no notes, no progress and no closing remarks' }
        @{ Name = '--noninteractive'; Tip = 'Read no key from the keyboard while a scan runs' }
        @{ Name = '--stats-every'; Tip = 'Print a progress line on standard error every TIME' }
        @{ Name = '--iflist'; Tip = 'Print the network interfaces of this machine (name, state, hardware address and addresses) and its routes, and exit' }
        @{ Name = '-V'; Tip = 'Print the version and exit' }
        @{ Name = '--version'; Tip = 'Print the version and exit' }
        @{ Name = '-h'; Tip = 'Print this help and exit' }
        @{ Name = '--help'; Tip = 'Print this help and exit' }
    )
    $commands = @(
        @{ Name = 'vuln'; Tip = 'Keep and query the local vulnerability index' }
        @{ Name = 'vendor'; Tip = 'Keep and query the local registry of hardware address makers' }
    )
    $kept = @('update', 'status', 'lookup')
    $choices = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    $choices['-color'] = @('auto', 'always', 'never')
    $choices['--color'] = @('auto', 'always', 'never')
    $choices['-colour'] = @('auto', 'always', 'never')
    $choices['--colour'] = @('auto', 'always', 'never')
    $commandChoices = @('-color', '--color', '-colour', '--colour')

    # The words typed so far, the program's name first. The word being
    # completed is the last of them unless it is still empty.
    $typed = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })
    $position = $typed.Count
    if ($wordToComplete -ne '') { $position = $typed.Count - 1 }

    if ($position -ge 2 -and $typed[1] -cin @('vuln', 'vendor')) {
        # A command of its own: the value of its colour option, or the word
        # after it, and nothing more.
        $offered = @()
        if ($position -ge 3 -and $typed[$position - 1] -cin $commandChoices) {
            $offered = $choices[$typed[$position - 1]] | ForEach-Object { @{ Name = $_; Tip = $_ } }
        } elseif ($position -eq 2) {
            $offered = $kept | ForEach-Object { @{ Name = $_; Tip = $_ } }
        }
    } elseif ($position -ge 2 -and $choices.ContainsKey($typed[$position - 1])) {
        # The value of an option that is one of a fixed few words.
        $offered = $choices[$typed[$position - 1]] | ForEach-Object { @{ Name = $_; Tip = $_ } }
    } elseif ($wordToComplete -like '-*') {
        $offered = $options
    } elseif ($position -eq 1) {
        $offered = $commands
    } else {
        $offered = @()
    }

    $offered | Where-Object { $_.Name -clike "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Tip)
    }
}
