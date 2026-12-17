# bash completion for raadmap and raad.
# Generated from RaadMap's option table by "raadmap completion bash". Do not edit by hand.
_raadmap() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    COMPREPLY=()

    # A command of its own: the value of its colour option, or the word
    # after it, and nothing more.
    if [ "$COMP_CWORD" -ge 2 ]; then
        case "${COMP_WORDS[1]}" in
            vuln|vendor)
                case "$prev" in
                    -color|--color|-colour|--colour)
                        COMPREPLY=( $(compgen -W "auto always never" -- "$cur") )
                        return ;;
                esac
                if [ "$COMP_CWORD" -eq 2 ]; then
                    COMPREPLY=( $(compgen -W "update status lookup" -- "$cur") )
                fi
                return ;;
        esac
    fi

    # The value of the option before the cursor.
    case "$prev" in
        -color|--color|-colour|--colour)
            COMPREPLY=( $(compgen -W "auto always never" -- "$cur") )
            return ;;
        -iL|--targets-file|--exclude-file|--excludefile|-oN|--output-text|-oX|--output-xml|-oG|--output-grep|-oJ|-o|--output-jsonl|-oH|--output-html|-oA|--output-all|--resume)
            compopt -o filenames 2>/dev/null
            COMPREPLY=( $(compgen -f -- "$cur") )
            return ;;
        --db)
            compopt -o filenames 2>/dev/null
            COMPREPLY=( $(compgen -d -- "$cur") )
            return ;;
        --targets|--exclude|--max-targets|-p|--ports|--top-ports|--exclude-ports|--discovery-ports|-e|--interface|--discovery-passes|--dns-servers|--reverse-timeout|--depth|--version-intensity|--user-agent|-T|--timing|--rate|--max-rate|--min-rate|--scan-delay|--max-scan-delay|--concurrency|--max-parallelism|--min-concurrency|--min-parallelism|--identify-concurrency|--timeout|--max-rtt-timeout|--initial-rtt-timeout|--min-rtt-timeout|--retries|--max-retries|--retry-sample|--host-timeout|--probe-timeout|--greeting-wait|--port-budget|--host-group|--max-hostgroup|--min-hostgroup|--stylesheet|--vuln-limit|--stats-every)
            # A number, a list or a time: nothing a shell can suggest.
            return ;;
    esac

    case "$cur" in
        -*)
            COMPREPLY=( $(compgen -W "--targets -iL --targets-file --exclude --exclude-file --excludefile --max-targets -6 --ipv6 -4 --ipv4 -sL --list-targets -p --ports --top-ports -F --fast --exclude-ports -r --in-order -Pn -P0 -PN --skip-discovery -sn -sP --discovery-only --discovery-ports -PS -PA -PU -PY -PP --discovery-timestamp -PM --discovery-mask --local-network -PR --discovery-neighbours -PE --discovery-echo -e --interface --discovery-passes -n --no-reverse -R --reverse-always --system-dns --dns-servers --reverse-timeout -sT --connect -sS --syn -sA --ack -sW --window -sM --fin-ack -sY --sctp -sO --ip-protocols --traceroute -sU --udp -sV --identify --depth --version-light --version-all --version-intensity -A --all-detail --no-capability-questions --probe-fragile-ports --version-trace --user-agent --db --unprivileged -T --timing --rate --max-rate --min-rate --scan-delay --max-scan-delay --concurrency --max-parallelism --min-concurrency --min-parallelism --identify-concurrency --timeout --max-rtt-timeout --initial-rtt-timeout --min-rtt-timeout --retries --max-retries --retry-sample --host-timeout --probe-timeout --greeting-wait --port-budget --host-group --max-hostgroup --min-hostgroup -oN --output-text -oX --output-xml -oG --output-grep -oJ -o --output-jsonl -oH --output-html -oA --output-all --append-output --resume --stylesheet --webxml --no-stylesheet --open --show-closed --show-filtered --show-all --no-vuln --vuln-limit --reason --color --colour --packet-trace -v --verbose -d --debug -q --quiet --noninteractive --stats-every --iflist -V --version -h --help" -- "$cur") ) ;;
        *)
            if [ "$COMP_CWORD" -eq 1 ]; then
                COMPREPLY=( $(compgen -W "vuln vendor" -- "$cur") )
            fi ;;
    esac
}
complete -F _raadmap raadmap raad
