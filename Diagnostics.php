<?php
declare(strict_types=1);

/**
 * The measurements: DNS, WHOIS, SSL/TLS, DMARC, SMTP, IP lookup and the fallback of the page test.
 *
 * Every public method is one tool. It gets a checked name, address or URL and returns an array that index.php sends to the
 * page as JSON: a title, columns and rows, or the parts of a richer report (certificates, requests).
 *
 * Rules all methods follow, because strangers decide what is asked here:
 *  - Names are looked up at public resolvers (Cloudflare, then Google), never in the server's own DNS.
 *  - A connection only goes to a public address, and to exactly the address that was checked (publicAddresses, fetch, socket).
 *    So nobody can use these tools to look inside the server's own network.
 *  - Every measurement has one deadline, and every answer a maximum size.
 *  - Nothing is logged in anywhere, no mail is sent and nothing is changed.
 *
 * All texts are written in Dutch; Language.php translates them on the way out. InvalidArgumentException: the visitor typed
 * something unusable. RuntimeException: the measurement failed. Both have a message that the visitor may read.
 */
final class Diagnostics
{
    /** Answers of the resolvers during this request, by "resolver/name/type" */
    private array $dnsCache = [];

    /** Moment (microtime) at which every measurement stops */
    private float $deadline;

    /** One object per request: the time starts here. 22 seconds stays under the usual limit of a web server (30). */
    public function __construct()
    {
        $this->deadline = microtime(true) + 22;
    }

    /**
     * A host name as it is used in DNS: lower case, without the last point, letters with accents as punycode.
     * Anything else (an IP address, a single word, a URL) is refused.
     */
    public static function host(string $input): string
    {
        $name = strtolower(rtrim(trim($input), '.'));
        if (function_exists('idn_to_ascii')) $name = idn_to_ascii($name, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: '';
        if (strlen($name) > 253 || !preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)$/D', $name)) {
            throw new InvalidArgumentException('Vul een geldige publieke domeinnaam in.');
        }
        return $name;
    }

    /**
     * Whether an address is on the public internet: no private, local, reserved, documentation or tunnel address.
     * The guard against requests into the own network; every connection passes it.
     */
    public static function publicIp(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return false;
        $bin = inet_pton($ip);
        if (strlen($bin) === 16) {
            return (ord($bin[0]) & 224) === 32
                && !str_starts_with($bin, "\x20\x01\x0d\xb8")
                && !str_starts_with($bin, "\x20\x02")
                && !str_starts_with($bin, "\x20\x01\x00\x00");
        }
        $bytes = array_values(unpack('C*', $bin));
        [$a, $b, $c] = $bytes;
        return $a < 224 && $a !== 0
            && !($a === 100 && $b >= 64 && $b <= 127)
            && !($a === 198 && in_array($b, [18, 19], true))
            && !($a === 192 && (($b === 0 && in_array($c, [0, 2], true)) || ($b === 88 && $c === 99)))
            && !($a === 198 && $b === 51 && $c === 100)
            && !($a === 203 && $b === 0 && $c === 113);
    }

    /** Seconds until the deadline, never below 0 */
    private function timeLeft(): float
    {
        return max(0, $this->deadline - microtime(true));
    }

    /**
     * One DNS question over HTTPS, as the decoded JSON answer. Status is null when the resolver gave no answer.
     * The address of the resolver is fixed, so this works without DNS of its own.
     */
    private function query(string $name, string $type, string $resolver = 'cloudflare'): array
    {
        $key = "$resolver/$name/$type";
        if (isset($this->dnsCache[$key])) return $this->dnsCache[$key];
        if ($this->timeLeft() < .25) return ['Status' => null, 'error' => 'Tijdslimiet bereikt'];
        [$base, $pin] = $resolver === 'google'
            ? ['https://dns.google/resolve', 'dns.google:443:8.8.8.8']
            : ['https://cloudflare-dns.com/dns-query', 'cloudflare-dns.com:443:1.1.1.1'];
        $c = curl_init($base . '?' . http_build_query(['name' => $name, 'type' => $type, 'do' => 'true']));
        curl_setopt_array($c, [CURLOPT_HTTPHEADER => ['Accept: application/dns-json'], CURLOPT_RETURNTRANSFER => true,
            CURLOPT_RESOLVE => [$pin], CURLOPT_FOLLOWLOCATION => false, CURLOPT_PROXY => '', CURLOPT_CONNECTTIMEOUT_MS => 950,
            CURLOPT_TIMEOUT_MS => min(2100, (int)($this->timeLeft() * 1000)), CURLOPT_MAXFILESIZE => 65536]);
        $raw = curl_exec($c);
        $data = is_string($raw) ? json_decode($raw, true) : null;
        return $this->dnsCache[$key] = is_array($data) && isset($data['Status']) ? $data : ['Status' => null, 'error' => 'Resolver gaf geen antwoord'];
    }

    /** The records of one type (the DNS number of that type) out of an answer */
    private function records(array $result, int $type): array
    {
        return array_values(array_filter($result['Answer'] ?? [], static fn(array $rr): bool => ($rr['type'] ?? null) === $type));
    }

    /** The IPv4 and IPv6 addresses of a name. One address that is not public is enough to refuse the whole name. */
    private function publicAddresses(string $host): array
    {
        $ips = [];
        foreach (['A' => 1, 'AAAA' => 28] as $type => $code) {
            $answer = $this->query($host, $type);
            if ($answer['Status'] === null) $answer = $this->query($host, $type, 'google'); // no answer is not the same as no address
            foreach ($this->records($answer, $code) as $rr) {
                if (!self::publicIp($rr['data'])) throw new RuntimeException('Dit adres verwijst naar een afgeschermd IP-adres.');
                $ips[] = $rr['data'];
            }
        }
        if (!$ips) throw new RuntimeException('Geen publiek IP-adres gevonden.');
        return array_values(array_unique($ips));
    }

    /** The name of a DNS status code */
    private static function status(?int $status): string
    {
        return match($status) {0 => 'NOERROR', 2 => 'SERVFAIL', 3 => 'NXDOMAIN', 5 => 'REFUSED', null => 'Geen antwoord', default => (string)$status};
    }


    /** Whether a TXT record is meant as SPF, also with a mistake in it such as "v = spf1" */
    private static function isSpf(string $text): bool
    {
        return (bool)preg_match('/\bv\s*=\s*spf1\b/i', $text);
    }

    /** Whether the domain of an SPF term is valid; macros such as %{i} count as one label */
    private static function spfDomain(string $domain): bool
    {
        $expanded = preg_replace('/%(?:[%_-]|\{[slodipvh]\d*r?[.\-+,\/_=]*\})/i', 'x', $domain, -1, $macros);
        if ($expanded === null || str_contains($expanded, '%')) return false;
        if (str_ends_with($expanded, '.')) $expanded = substr($expanded, 0, -1);
        $labels = explode('.', $expanded);
        if (!$macros && count($labels) < 2) return false;
        foreach ($labels as $label) {
            if (!preg_match('/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/iD', $label)) return false;
        }
        return true;
    }

    /**
     * Checks the text of one SPF record (RFC 7208): ['errors' => [...], 'warnings' => [...]].
     * Only the record itself: an include is not opened, so DNS lookups inside it are not counted.
     */
    public static function spfSyntax(string $value): array
    {
        $errors = [];
        $warnings = [];
        if (preg_match('/[\x00-\x1f\x7f]/', $value)) $errors[] = 'Gebruik spaties tussen SPF-termen.';
        $parts = preg_split('/\s+/', trim($value), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        if (strtolower(array_shift($parts) ?? '') !== 'v=spf1' || !preg_match('/^v=spf1(?:\s|$)/iD', $value)) {
            return ['errors'=>array_merge($errors, ['Begin het TXT-record met v=spf1.']), 'warnings'=>[]];
        }
        $modifiers = [];
        $all = false;
        $lookups = 0;
        foreach ($parts as $part) {
            if (preg_match('/^([a-z][a-z0-9_.-]*)=(.*)$/iD', $part, $m)) {
                $name = strtolower($m[1]);
                if ($name === 'v') $errors[] = 'v=spf1 mag maar één keer voorkomen.';
                if (in_array($name, ['redirect','exp'], true)) {
                    if (isset($modifiers[$name])) $errors[] = 'Dubbele modifier '.$name.'.';
                    if (!self::spfDomain($m[2])) $errors[] = 'Ongeldige domeinwaarde bij '.$name.'.';
                    $modifiers[$name] = true;
                }
                continue;
            }

            $term = ltrim($part, '+-~?');
            if (strlen($part) - strlen($term) > 1 || !preg_match('/^([a-z][a-z0-9]*)(.*)$/iD', $term, $m)) {
                $errors[] = 'Ongeldige term '.$part.'.';
                continue;
            }
            $name = strtolower($m[1]);
            $arg = $m[2];
            if ($all) $warnings[] = 'Mechanisme '.$part.' staat na all en wordt daardoor niet bereikt.';
            if (in_array($name, ['include','a','mx','ptr','exists'], true) && !$all) $lookups++;

            if ($name === 'all') {
                if ($arg !== '') $errors[] = 'Het all-mechanisme accepteert geen waarde.';
                else $all = true;
            } elseif (in_array($name, ['include','exists','ptr'], true)) {
                if ($name === 'ptr') $warnings[] = 'Gebruik van ptr wordt afgeraden.';
                if (($arg !== '' || $name !== 'ptr') && (!str_starts_with($arg, ':') || !self::spfDomain(substr($arg, 1)))) {
                    $errors[] = 'Ongeldige domeinwaarde bij '.$part.'.';
                }
            } elseif (in_array($name, ['ip4','ip6'], true)) {
                $ipv4 = $name === 'ip4';
                $ip = explode('/', substr($arg, 1));
                if (!str_starts_with($arg, ':') || !filter_var($ip[0], FILTER_VALIDATE_IP, $ipv4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6)) {
                    $errors[] = 'Ongeldig '.$name.'-adres bij '.$part.'.';
                }
                if (count($ip) > 2 || (isset($ip[1]) && (!ctype_digit($ip[1]) || (int)$ip[1] > ($ipv4 ? 32 : 128)))) {
                    $errors[] = 'Ongeldige CIDR-lengte bij '.$part.'.';
                }
            } elseif (in_array($name, ['a','mx'], true)) {
                if (preg_match('~(?:/(\d+))?//(\d+)$|/(\d+)$~D', $arg, $cidr, PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL)) {
                    $v4 = $cidr[1][0] ?? $cidr[3][0] ?? null;
                    $v6 = $cidr[2][0] ?? null;
                    if (($v4 !== null && (int)$v4 > 32) || ($v6 !== null && (int)$v6 > 128)) {
                        $errors[] = 'Ongeldige CIDR-lengte bij '.$part.'.';
                    }
                    $arg = substr($arg, 0, $cidr[0][1]);
                }
                if ($arg !== '' && (!str_starts_with($arg, ':') || !self::spfDomain(substr($arg, 1)))) {
                    $errors[] = 'Ongeldige domeinwaarde of prefix bij '.$part.'.';
                }
            } else {
                $errors[] = 'Onbekend SPF-mechanisme '.$name.'.';
            }
        }
        if ($all && isset($modifiers['redirect'])) $warnings[] = 'redirect wordt genegeerd omdat all aanwezig is.';
        if (!$all && isset($modifiers['redirect'])) $lookups++;
        if ($lookups > 10) $warnings[] = 'Het record bevat meer dan tien DNS-afhankelijke termen. De controle telt geneste opvragingen niet mee.';
        return ['errors'=>array_values(array_unique($errors)), 'warnings'=>array_values(array_unique($warnings))];
    }

    /** DNS records for the page, lowest TTL first, with the SPF check for each SPF record */
    private static function dnsRecords(array $rows, string $type): array
    {
        $records = [];
        $spfRecords = [];
        foreach ($rows as $row) {
            $value = (string)$row['data'];
            $host = strtolower((string)$row['name']);
            $plain = $type === 'TXT' ? self::txt($value) : '';
            $spf = self::isSpf($plain);
            if ($spf && preg_match('/^v=spf1(?:\s|$)/i', $plain)) $spfRecords[$host][$plain] = true;
            $records[] = ['name'=>$host, 'ttl'=>(int)$row['TTL'], 'value'=>$value, 'spf'=>$spf ? self::spfSyntax($plain) : null];
        }
        foreach ($records as &$record) {
            if ($record['spf'] !== null && count($spfRecords[$record['name']] ?? []) > 1) {
                $record['spf']['errors'][] = 'Meerdere v=spf1-records op deze naam. Publiceer één SPF-record.';
            }
        }
        unset($record);
        usort($records, static fn(array $a, array $b): int => ($a['ttl'] <=> $b['ttl'])
            ?: (($b['spf'] !== null) <=> ($a['spf'] !== null))
            ?: strnatcasecmp($a['value'], $b['value']));
        return $records;
    }

    /** The names of a certificate as a list, without the "DNS:" OpenSSL puts before each of them */
    private static function certificateNames(string $san): array
    {
        $names = array_map(static fn(string $n): string => preg_replace(['/^DNS:/', '/^IP Address:/'], ['', 'IP '], trim($n)), explode(',', $san));
        $names = array_values(array_unique(array_filter($names, 'strlen')));
        usort($names, 'strnatcasecmp');
        return $names;
    }

    /** Tool DNS: all usual record types of a name, per resolver */
    public function dns(string $domain): array
    {
        $groups = [];
        foreach (['A'=>1,'AAAA'=>28,'CNAME'=>5,'NS'=>2,'SOA'=>6,'MX'=>15,'TXT'=>16,'CAA'=>257,'HTTPS'=>65,'DS'=>43,'DNSKEY'=>48] as $type => $code) {
            foreach (['cloudflare','google'] as $name) {
                $answer = $this->query($domain, $type, $name);
                $rr = $this->records($answer, $code);
                $groups[$name][] = [$type, self::status($answer['Status']), !empty($answer['AD']) ? 'Ja' : '—',
                    $rr ? self::dnsRecords($rr, $type) : '—'];
            }
        }
        // One table per resolver: the page shows them as tabs
        return ['title'=>'DNS-records', 'columns'=>['Type','Antwoord','DNSSEC AD','Waarde en TTL'],
            'groups'=>array_map(static fn(string $name): array => ['label'=>ucfirst($name), 'rows'=>$groups[$name]], array_keys($groups))];
    }

    /** The text of a TXT record: the quoted parts put together */
    private static function txt(string $value): string
    {
        if (!preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $value, $m)) return trim($value);
        return implode('', array_map('stripcslashes', $m[1]));
    }

    /** JSON from a registration service, following at most three redirects over HTTPS: [status, data, host that answered] */
    private function registrationJson(string $url, int $limit): array
    {
        for ($hop = 0; $hop < 4; $hop++) {
            if (!str_starts_with($url, 'https://')) throw new RuntimeException('De registry bood geen veilige HTTPS-route.');
            $result = $this->fetch($url, $limit);
            if (in_array($result['status'], [301,302,303,307,308], true) && isset($result['headers']['location'])) {
                $url = self::relative($result['headers']['location'], $url);
                continue;
            }
            return [$result['status'], json_decode($result['body'], true), parse_url($url, PHP_URL_HOST)];
        }
        throw new RuntimeException('Te veel doorverwijzingen bij de registry.');
    }

    /** The plain answer of a WHOIS server (port 43), at most 64 KB */
    private function whoisRequest(string $host, string $query): string
    {
        $host = self::host($host);
        $socket = $this->socket($host, $this->publicAddresses($host)[0], 43, false);
        try {
            fwrite($socket, $query."\r\n");
            $response = '';
            while (!feof($socket) && strlen($response) < 65536 && $this->timeLeft() > 0) {
                $chunk = fread($socket, min(4096, 65536 - strlen($response)));
                if ($chunk === false || $chunk === '') break;
                $response .= $chunk;
            }
            if ($response === '') throw new RuntimeException('De WHOIS-server gaf geen antwoord.');
            return $response;
        } finally { fclose($socket); }
    }

    /** Table rows out of an RDAP answer. Contact details of persons are left out on purpose: only the registrar's name is shown. */
    public static function rdapRows(array $data): array
    {
        $rows = [['Domeinnaam', strtolower((string)($data['ldhName'] ?? '—'))]];
        if (isset($data['unicodeName']) && $data['unicodeName'] !== ($data['ldhName'] ?? '')) $rows[] = ['Unicode-naam', $data['unicodeName']];
        if (!empty($data['handle'])) $rows[] = ['Registry-ID', $data['handle']];
        foreach ($data['entities'] ?? [] as $entity) {
            if (!in_array('registrar', (array)($entity['roles'] ?? []), true)) continue;
            foreach ($entity['vcardArray'][1] ?? [] as $entry) {
                if (in_array($entry[0] ?? '', ['fn','org'], true) && is_string($entry[3] ?? null) && $entry[3] !== '') {
                    $rows[] = ['Registrar', $entry[3]];
                    break;
                }
            }
            foreach ($entity['publicIds'] ?? [] as $id) {
                if (($id['type'] ?? '') === 'IANA Registrar ID') $rows[] = ['IANA Registrar-ID', $id['identifier']];
            }
            break;
        }
        foreach ($data['status'] ?? [] as $value) if (is_string($value)) $rows[] = ['Status', $value];
        $events = ['registration'=>'Geregistreerd','expiration'=>'Verloopt','last changed'=>'Laatst gewijzigd','transfer'=>'Overgedragen'];
        foreach ($data['events'] ?? [] as $event) {
            $action = $event['eventAction'] ?? '';
            if (isset($events[$action], $event['eventDate'])) $rows[] = [$events[$action], $event['eventDate']];
        }
        foreach ($data['nameservers'] ?? [] as $ns) {
            if (!empty($ns['ldhName'])) $rows[] = ['Nameserver', $ns['ldhName']];
        }
        if (isset($data['secureDNS']['delegationSigned'])) $rows[] = ['DNSSEC', $data['secureDNS']['delegationSigned'] ? 'Delegatie ondertekend' : 'Delegatie niet ondertekend'];
        return $rows;
    }

    /**
     * Table rows out of the free text of an old WHOIS server. Only known fields: everything else, such as names of persons, is left out.
     * [] when the text has no domain name, so "not found" texts are not taken for a registration.
     */
    public static function legacyWhoisRows(string $reply): array
    {
        $rows = [];
        $fields = [
            'domain name'=>'Domeinnaam','domain'=>'Domeinnaam','registry domain id'=>'Registry-ID',
            'registrar'=>'Registrar','sponsoring registrar'=>'Registrar','registrar iana id'=>'IANA Registrar-ID',
            'domain status'=>'Status','status'=>'Status','creation date'=>'Geregistreerd','date created'=>'Geregistreerd',
            'created'=>'Geregistreerd','registered'=>'Geregistreerd','registry expiry date'=>'Verloopt','expiry date'=>'Verloopt',
            'expiration date'=>'Verloopt','expires'=>'Verloopt','updated date'=>'Laatst gewijzigd','last modified'=>'Laatst gewijzigd',
            'name server'=>'Nameserver','nserver'=>'Nameserver','dnssec'=>'DNSSEC'
        ];
        $pending = '';
        foreach (preg_split('/\R/', $reply) as $line) {
            if (preg_match('/^([a-z][a-z ]{0,32}):\h*(.*)$/iD', $line, $m)) {
                $key = strtolower(trim($m[1]));
                $pending = in_array($key, ['domain nameservers','nameservers'], true) ? 'Nameserver' : ($key === 'flags' ? 'Registryvlag' : '');
                if (!isset($fields[$key])) continue;
                $value = trim($m[2]);
                if ($fields[$key] === 'Status' && strtoupper($value) === 'NOT AVAILABLE') $value = 'Geregistreerd · niet beschikbaar voor registratie';
                if ($value !== '') $rows[] = [$fields[$key], substr($value, 0, 340)];
                elseif ($key === 'registrar') $pending = 'Registrar';
            } elseif ($pending !== '' && preg_match('/^\h+(\S.*)$/D', $line, $m)) {
                $value = trim($m[1]);
                if ($pending === 'Registrar' && preg_match('/^(name|website|url):\h*(.*)$/iD', $value, $field)) {
                    if ($field[2] !== '') $rows[] = [strtolower($field[1]) === 'name' ? 'Registrar' : 'Registrarwebsite', substr(trim($field[2]), 0, 340)];
                    continue;
                }
                if ($pending === 'Nameserver') {
                    $name = preg_split('/\s+/', $value)[0];
                    try { $rows[] = ['Nameserver', self::host($name)]; } catch (InvalidArgumentException) {}
                    continue;
                }
                if ($pending === 'Registrar' && str_contains($value, ':')) continue;
                $rows[] = [$pending, substr($value, 0, 340)];
                if ($pending === 'Registrar') $pending = '';
            } else {
                $pending = '';
            }
        }
        if (!in_array('Domeinnaam', array_column($rows, 0), true)) return [];
        return array_slice($rows, 0, 70);
    }

    /** Tool WHOIS: registration details, by RDAP as IANA lists it and by the WHOIS server of the registry when there is no RDAP */
    public function whois(string $domain): array
    {
        $domain = self::host($domain);
        $tld = substr(strrchr($domain,'.'),1);
        $base = ['title'=>'WHOIS-registratiegegevens','columns'=>['Gegeven','Waarde']];
        [$code,$registry] = $this->registrationJson('https://data.iana.org/rdap/dns.json',400_000);
        if ($code !== 200 || !is_array($registry['services'] ?? null)) throw new RuntimeException('De IANA-index is tijdelijk niet bereikbaar.');
        foreach ($registry['services'] as [$suffixes,$urls]) {
            if (!in_array($tld, $suffixes, true)) continue;
            foreach ($urls as $url) {
                if (!str_starts_with($url, 'https://')) continue;
                [$code,$data,$from] = $this->registrationJson(rtrim($url,'/').'/domain/'.$domain,400_000);
                if ($code === 404) return $base + ['rows'=>[['Domeinnaam',$domain],['Resultaat','Geen registratieobject gevonden'],['Bron','RDAP · '.$from]]];
                if ($code === 200 && is_array($data) && ($data['objectClassName'] ?? '') === 'domain') {
                    return $base + ['rows'=>array_merge(self::rdapRows($data),[['Bron','RDAP · '.$from]])];
                }
                if ($code === 429) throw new RuntimeException('De registry heeft een tijdelijke zoeklimiet bereikt.');
            }
            break;
        }
        $directory = $this->whoisRequest('whois.iana.org', $tld);
        if (!preg_match('/^\h*whois:\h*(\S+)[\h\r]*$/mi', $directory, $m)) {
            return $base + ['rows'=>[['Domeinnaam',$domain],['Resultaat','IANA vermeldt geen bruikbare RDAP- of WHOIS-server voor .'.$tld]]];
        }
        $registryHost = self::host($m[1]);
        $reply = $this->whoisRequest($registryHost, $domain);
        $rows = self::legacyWhoisRows($reply);
        if ($rows && $tld === 'be') {
            $labels = array_column($rows, 0);
            if (!in_array('Verloopt', $labels, true)) $rows[] = ['Verloopt', 'Geen vervaldatum in het openbare registry-antwoord'];
            if (!in_array('DNSSEC', $labels, true)) {
                $ds = $this->query($domain, 'DS');
                if (($ds['Status'] ?? null) === 0) {
                    $records = $this->records($ds, 43);
                    $rows[] = ['DNSSEC', $records ? 'DS-record aanwezig (publieke DNS)' : 'Geen DS-record gevonden (publieke DNS)'];
                }
            }
        }
        if (!$rows) {
            $known = preg_match('/^\h*(?:no match|not found|no entries found|no such domain|is free)\b/im',$reply);
            $rows = [['Domeinnaam',$domain],['Resultaat',$known ? 'Geen registratieobject gevonden' : 'Geen leesbare registratiegegevens ontvangen. Controleer het geregistreerde domein.']];
        }
        return $base + ['rows'=>array_merge($rows,[['Bron','WHOIS · '.$registryHost]])];
    }

    /** The tags of a DMARC record (RFC 7489) as name => value; an exception with the reason when the record is not valid */
    public static function dmarcTags(string $record): array
    {
        $tags = [];
        foreach (array_filter(array_map('trim', explode(';', $record)), 'strlen') as $part) {
            if (!preg_match('/^([a-z][a-z0-9]*)\s*=\s*(.+)$/iD', $part, $m)) throw new InvalidArgumentException('Een tag heeft geen geldige naam of waarde.');
            $tag = strtolower($m[1]);
            if (isset($tags[$tag])) throw new InvalidArgumentException("Dubbele tag: $tag.");
            $tags[$tag] = trim($m[2]);
        }
        if (array_slice(array_keys($tags),0,2) !== ['v','p'] || strtoupper($tags['v'] ?? '') !== 'DMARC1'
            || !in_array(strtolower($tags['p'] ?? ''), ['none','quarantine','reject'], true)) {
            throw new InvalidArgumentException('Begin met v=DMARC1 en een geldige p-tag.');
        }
        foreach (['sp','np'] as $tag) if (isset($tags[$tag]) && !in_array(strtolower($tags[$tag]),['none','quarantine','reject'],true)) throw new InvalidArgumentException("Ongeldige $tag-tag.");
        foreach (['adkim','aspf'] as $tag) if (isset($tags[$tag]) && !in_array(strtolower($tags[$tag]),['r','s'],true)) throw new InvalidArgumentException("Ongeldige $tag-tag.");
        if (isset($tags['pct']) && (!ctype_digit($tags['pct']) || (int)$tags['pct'] > 100)) throw new InvalidArgumentException('pct moet tussen 0 en 100 liggen.');
        if (isset($tags['ri']) && !ctype_digit($tags['ri'])) throw new InvalidArgumentException('ri moet een geheel aantal seconden zijn.');
        if (isset($tags['fo']) && !preg_match('/^(?:[01ds])(?::[01ds])*$/Di', $tags['fo'])) throw new InvalidArgumentException('Ongeldige fo-tag.');
        if (isset($tags['rf']) && !preg_match('/^[a-z0-9-]+(?::[a-z0-9-]+)*$/Di', $tags['rf'])) throw new InvalidArgumentException('Ongeldige rf-tag.');
        foreach (['rua','ruf'] as $tag) if (isset($tags[$tag])) foreach (explode(',', $tags[$tag]) as $uri) {
            if (!preg_match('/^mailto:([^!\s]+)(?:!\d+[kmgt]?)?$/iD', trim($uri), $m) || !filter_var($m[1], FILTER_VALIDATE_EMAIL)) {
                throw new InvalidArgumentException("Ongeldige mailto-URI in $tag.");
            }
        }
        return $tags;
    }

    /** Tool DMARC: the record of the domain, its policy, and whether other domains accept the reports sent to them */
    public function dmarc(string $domain): array
    {
        $answer = $this->query('_dmarc.'.$domain,'TXT');
        $records = array_values(array_filter(array_map(static fn($r)=>self::txt($r['data']), $this->records($answer,16)),
            static fn($r)=>preg_match('/^v\s*=\s*DMARC1(?:\s*;|\s*$)/iD', $r)));
        $count = count($records);
        $rows = [
            ['DMARC Record Published',$count ? 'Pass' : 'Fail',$count ? 'DMARC-record gevonden.' : self::status($answer['Status']).'. Geen DMARC-record op _dmarc.'.$domain.'.'],
            ['DMARC Multiple Records',$count === 1 ? 'Pass' : ($count ? 'Fail' : '—'), "$count DMARC-record(s). Precies één is vereist."]
        ];
        $tags = [];
        try {
            if ($count === 1) {
                $tags = self::dmarcTags($records[0]);
                $rows[] = ['DMARC Syntax Check','Pass','Het record is syntactisch geldig.'];
            } else $rows[] = ['DMARC Syntax Check','—','Er is één record nodig.'];
        } catch (InvalidArgumentException $e) { $rows[] = ['DMARC Syntax Check','Fail',$e->getMessage()]; }
        if ($tags) {
            $active = strtolower($tags['p']) !== 'none' && (int)($tags['pct'] ?? 100) > 0;
            $rows[] = ['DMARC Policy Enabled',$active ? 'Pass' : 'Waarschuwing','p='.$tags['p'].' · pct='.($tags['pct'] ?? 100).'%'];
            $external = [];
            foreach (['rua','ruf'] as $type) foreach (explode(',', $tags[$type] ?? '') as $uri) {
                if (preg_match('/@([^!\s]+)(?:!.*)?$/', trim($uri), $m)) {
                    $target = self::host($m[1]);
                    if ($target !== $domain && !str_ends_with($target,'.'.$domain)) $external[$target] = true;
                }
            }
            if (!$external) $rows[] = ['DMARC External Validation','Pass','Geen externe rapportagebestemmingen.'];
            foreach (array_slice(array_keys($external),0,10) as $dest) {
                $name = $domain.'._report._dmarc.'.$dest;
                $authorization = $this->query($name,'TXT');
                $ok = false;
                foreach ($this->records($authorization,16) as $r) if (preg_match('/^\s*v\s*=\s*DMARC1(?:\s*;|\s*$)/iD',self::txt($r['data']))) $ok = true;
                $rows[] = ['DMARC External Validation',$ok ? 'Pass' : ($authorization['Status'] === null ? '—' : 'Fail'),$name];
            }
            if (count($external) > 10) $rows[] = ['DMARC External Validation','—','De eerste tien externe bestemmingen zijn gecontroleerd.'];
        }
        foreach ($records as $record) $rows[] = ['TXT-record','',$record];
        return ['title'=>'DMARC-rapport','columns'=>['Controle','Resultaat','Details'],'rows'=>$rows];
    }

    /**
     * An open TCP connection to one checked address.
     * $verify: check the certificate when TLS is switched on later. $ciphers: only for testing old TLS versions.
     */
    private function socket(string $host, string $ip, int $port, bool $verify, ?bool $verifyName = null, string $ciphers = '')
    {
        if ($this->timeLeft() < .25) throw new RuntimeException('Tijdslimiet bereikt.');
        $ctx = stream_context_create(['ssl'=>['peer_name'=>$host,'SNI_enabled'=>true,'verify_peer'=>$verify,'verify_peer_name'=>$verifyName ?? $verify,
            'capture_peer_cert'=>true,'capture_peer_cert_chain'=>true,'disable_compression'=>true] + ($ciphers !== '' ? ['ciphers'=>$ciphers] : [])]);
        $addr = str_contains($ip, ':') ? "[$ip]" : $ip;
        $socket = @stream_socket_client("tcp://$addr:$port",$errno,$error,min(3.0,$this->timeLeft()),STREAM_CLIENT_CONNECT,$ctx);
        if (!$socket) throw new RuntimeException('De verbinding kon niet worden geopend.');
        stream_set_timeout($socket,2);
        return $socket;
    }

    /** The first text of a certificate name part (some certificates have it more than once) */
    private static function part(array $name, string $key): string
    {
        $value = $name[$key] ?? '';
        return (string)(is_array($value) ? reset($value) : $value);
    }

    /** Whether a certificate is valid for a name; *.example.com covers one level */
    private static function nameMatches(string $host, array $names): bool
    {
        foreach ($names as $name) {
            $name = strtolower($name);
            if ($name === $host || (str_starts_with($name, '*.') && str_contains($host, '.') && substr($host, strpos($host, '.') + 1) === substr($name, 2))) return true;
        }
        return false;
    }

    /** Turns on TLS: true, or false when the other side or the validation refuses. No answer in time is no result: an exception */
    private function crypto($socket, int $method): bool
    {
        $late = false; $start = microtime(true);
        set_error_handler(static function(int $no, string $text) use (&$late): bool { $late = $late || str_contains($text, 'timed out'); return true; });
        try { $on = stream_socket_enable_crypto($socket, true, $method) === true; } finally { restore_error_handler(); }
        if (!$on && ($late || microtime(true) - $start > 1.9)) throw new RuntimeException('De TLS-handshake duurde te lang.');
        return $on;
    }

    /** One TLS handshake with the certificates the server sends; null when it is refused */
    private function handshake(string $host, string $ip, bool $verify, bool $verifyName): ?array
    {
        $s = $this->socket($host, $ip, 443, $verify, $verifyName);
        try {
            if (!$this->crypto($s, STREAM_CRYPTO_METHOD_TLS_CLIENT)) return null;
            return ['ssl' => stream_context_get_options($s)['ssl'], 'crypto' => stream_get_meta_data($s)['crypto'] ?? []];
        } finally { fclose($s); }
    }

    /** Everything the report shows about the certificate on one address */
    private function certificate(string $host, string $ip): array
    {
        $got = $this->handshake($host, $ip, true, true);
        $trusted = $got !== null;
        $got ??= $this->handshake($host, $ip, false, false) ?? throw new RuntimeException('TLS-handshake mislukt.');
        $chainOk = $trusted || $this->handshake($host, $ip, true, false) !== null;
        $peer = $got['ssl']['peer_certificate'] ?? null;
        $cert = $peer ? openssl_x509_parse($peer) : false;
        if (!$cert) throw new RuntimeException('Het certificaat kon niet worden gelezen.');
        $now = time(); $from = (int)$cert['validFrom_time_t']; $to = (int)$cert['validTo_time_t'];
        $days = (int)floor(($to - $now) / 86400);
        $names = self::certificateNames($cert['extensions']['subjectAltName'] ?? '');
        $chain = []; $ordered = true; $previous = null;
        foreach ($got['ssl']['peer_certificate_chain'] ?? [$peer] as $k => $item) {
            $c = openssl_x509_parse($item);
            if (!$c) continue;
            if ($previous !== null && $previous !== $c['subject']) $ordered = false;
            $previous = $c['issuer'];
            openssl_x509_export($item, $pem);
            $chain[] = ['role' => $k === 0 ? 'Servercertificaat' : ($c['subject'] === $c['issuer'] ? 'Rootcertificaat' : 'Tussencertificaat'),
                'name' => self::part($c['subject'], 'CN') ?: ($k === 0 ? ($names[0] ?? '—') : (self::part($c['subject'], 'O') ?: '—')), 'org' => self::part($c['subject'], 'O'),
                'issuer' => self::part($c['issuer'], 'CN') ?: self::part($c['issuer'], 'O'), 'from' => (int)$c['validFrom_time_t'], 'to' => (int)$c['validTo_time_t'], 'pem' => $pem];
        }
        $last = end($chain);
        $key = openssl_pkey_get_public($peer);
        $info = $key ? openssl_pkey_get_details($key) : false;
        $bits = (int)($info['bits'] ?? 0);
        $type = match($info['type'] ?? null) {OPENSSL_KEYTYPE_RSA => 'RSA', OPENSSL_KEYTYPE_EC => 'ECDSA', default => ''};
        $signature = (string)($cert['signatureTypeSN'] ?? '');
        $strong = !preg_match('/md5|sha1(?!\d)/i', $signature) && !($type === 'RSA' && $bits < 2048) && !($type === 'ECDSA' && $bits < 256);
        $policy = (string)($cert['extensions']['certificatePolicies'] ?? '');
        $kind = str_contains($policy, '2.23.140.1.1') ? 'Uitgebreide validatie (EV)' : (str_contains($policy, '2.23.140.1.2.2') ? 'Organisatievalidatie (OV)' : (str_contains($policy, '2.23.140.1.2.1') ? 'Domeinvalidatie (DV)' : 'Onbekend'));
        if (count($names) > 1) $kind .= ', meerdere namen';
        if (array_filter($names, static fn(string $n): bool => str_starts_with($n, '*.'))) $kind .= ', wildcard';
        $scts = substr_count((string)($cert['extensions']['ct_precert_scts'] ?? ''), 'Signed Certificate Timestamp:');
        $nameOk = $trusted || self::nameMatches($host, $names);
        $expired = $to < $now;

        $checks = [];
        if ($chainOk) {
            $checks[] = ['pass', 'Uitgegeven door een vertrouwde certificaatautoriteit'];
            $checks[] = $ordered ? ['pass', 'Keten is compleet en staat in de juiste volgorde'] : ['warn', 'Keten is compleet, maar staat niet in de juiste volgorde'];
        } elseif ($expired) $checks[] = ['warn', 'Vertrouwen niet te beoordelen, omdat het certificaat is verlopen'];
        elseif ($cert['subject'] === $cert['issuer']) $checks[] = ['fail', 'Zelfondertekend certificaat: browsers vertrouwen dit niet'];
        else $checks[] = ['fail', 'Geen vertrouwde keten: er ontbreekt een tussencertificaat of de uitgever is onbekend'];
        $checks[] = $nameOk ? ['pass', 'Geldig voor '.$host] : ['fail', 'Niet geldig voor '.$host.': de naam staat niet in het certificaat'];
        $checks[] = $expired ? ['fail', 'Het certificaat is verlopen'] : ($from > $now ? ['fail', 'Het certificaat is nog niet geldig'] : ($days < 14 ? ['warn', 'Verloopt binnen 14 dagen'] : ['pass', 'Binnen de geldigheidsperiode']));
        $checks[] = $strong ? ['pass', 'Sterke sleutel en handtekening'] : ['fail', 'Zwakke sleutel of verouderde handtekening'];
        if ($chainOk) $checks[] = $scts >= 2 ? ['pass', 'Vastgelegd in Certificate Transparency-logs'] : ['warn', 'Geen of te weinig bewijs van Certificate Transparency in het certificaat'];

        return ['trusted' => $trusted, 'checks' => $checks, 'from' => $from, 'to' => $to, 'now' => $now, 'days' => $days,
            'name' => $chain[0]['name'] ?? '—', 'issuer' => implode(', ', array_filter([self::part($cert['issuer'], 'O'), self::part($cert['issuer'], 'CN'), self::part($cert['issuer'], 'C')])) ?: '—',
            'kind' => $kind, 'names' => $names, 'serial' => (string)($cert['serialNumberHex'] ?? '—'), 'sha256' => (string)openssl_x509_fingerprint($peer, 'sha256'),
            'key' => trim($type.' '.($bits ? $bits.' bits' : '')).' · '.($signature ?: '—'), 'scts' => $scts,
            'connection' => ($got['crypto']['protocol'] ?? '—').' · '.($got['crypto']['cipher_name'] ?? '—'),
            'chain' => $chain, 'root' => $chainOk && $last && $last['role'] !== 'Rootcertificaat' ? $last['issuer'] : ''];
    }

    /** The CAA records that count for a name: its own, or those of the nearest parent that has any */
    private function caa(string $host): array
    {
        for ($name = $host, $i = 0; $i < 5 && str_contains($name, '.'); $i++, $name = substr($name, strpos($name, '.') + 1)) {
            $answer = $this->query($name, 'CAA');
            if ($answer['Status'] === null) return ['name' => $name, 'records' => null];
            $found = array_map(static function(array $r): string {
                // Some resolvers answer in the generic form: \# length, then flags, tag length, tag and value in hex
                if (!preg_match('/^\\\\#\s+\d+\s+([0-9a-f\s]+)$/i', (string)$r['data'], $m)) return (string)$r['data'];
                $bin = (string)hex2bin(preg_replace('/\s+/', '', $m[1])); $n = ord($bin[1] ?? "\0");
                return ord($bin[0] ?? "\0").' '.substr($bin, 2, $n).' "'.substr($bin, 2 + $n).'"';
            }, $this->records($answer, 257));
            if ($found) return ['name' => $name, 'records' => $found];
        }
        return ['name' => '', 'records' => []];
    }

    /** Tool SSL/TLS: the certificate on at most three addresses, the TLS versions the server accepts, and the CAA records */
    public function tls(string $host): array
    {
        $start = microtime(true);
        $certs = []; $failed = []; $reached = null;
        foreach (array_slice($this->publicAddresses($host),0,3) as $ip) {
            try {
                $found = $this->certificate($host, $ip);
                $reached ??= $ip;
                // Most websites send the same certificate on IPv4 and IPv6: one report with both addresses
                $id = $found['sha256'].count($found['chain']).($found['trusted'] ? 't' : 'f');
                if (isset($certs[$id])) $certs[$id]['ips'][] = $ip; else $certs[$id] = ['ips' => [$ip]] + $found;
            } catch (RuntimeException $e) { $failed[] = ['ip' => $ip, 'error' => $e->getMessage()]; }
        }
        $protocols = [];
        foreach (['TLS 1.3'=>STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,'TLS 1.2'=>STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,'TLS 1.1'=>STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT,'TLS 1.0'=>STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT] as $name=>$method) {
            if ($reached === null) break;
            $old = in_array($name, ['TLS 1.1','TLS 1.0'], true); $s = null;
            try {
                // Without the lowered security level this server itself would refuse the old versions
                $s = $this->socket($host,$reached,443,false,false,'ALL:@SECLEVEL=0');
                $on = $this->crypto($s,$method);
                $protocols[] = $old ? ['name'=>$name,'state'=>$on?'fail':'pass','text'=>$on?'Ingeschakeld · verouderd, beter uitzetten':'Uitgeschakeld · zo hoort het']
                    : ['name'=>$name,'state'=>$on?'pass':($name==='TLS 1.2'?'none':'warn'),'text'=>$on?($name==='TLS 1.3'?'Ondersteund · nieuwste versie':'Ondersteund · nog veilig'):'Niet ondersteund'];
            } catch (RuntimeException $e) { $protocols[] = ['name'=>$name,'state'=>'none','text'=>'Niet gemeten']; }
            finally { if (is_resource($s)) fclose($s); }
        }
        return ['title'=>'SSL/TLS-rapport','certs'=>array_values($certs),'failed'=>$failed,'protocols'=>$protocols,'caa'=>$this->caa($host),
            'seconds'=>round(microtime(true)-$start,2),'note'=>'Niet gecontroleerd: intrekking van het certificaat (CRL/OCSP) en post-quantum-sleuteluitwisseling.'];
    }

    /** One answer of a mail server: [code, lines]; code 0 when it was not complete */
    private function smtpReply($s): array
    {
        $lines = [];
        $code = 0;
        for ($i=0;$i<30;$i++) {
            if ($this->timeLeft() <= 0) break;
            $line = fgets($s,1024);
            if ($line === false || !preg_match('/^(\d{3})([ -])(.*)\r?\n$/D',$line,$m)) break;
            $code = (int)$m[1]; $lines[] = trim($m[3]);
            if ($m[2] === ' ') return [$code,$lines];
        }
        return [0,$lines];
    }

    /** Sends one command and gives the answer, as smtpReply() */
    private function smtpCommand($s,string $command): array
    {
        fwrite($s,$command."\r\n");
        return $this->smtpReply($s);
    }

    /** The name that reverse DNS gives for an address, or '' */
    private function ptr(string $ip): string
    {
        $reverse = str_contains($ip,':') ? implode('.',str_split(strrev(bin2hex(inet_pton($ip))))).'.ip6.arpa'
            : implode('.',array_reverse(explode('.',$ip))).'.in-addr.arpa';
        return strtolower(rtrim($this->records($this->query($reverse,'PTR'),12)[0]['data'] ?? '', '.'));
    }

    /** Tool SMTP: the first two mail servers of a domain, up to and including STARTTLS. No sender, no recipient and no message are ever given. */
    public function smtp(string $domain): array
    {
        $mx = [];
        foreach ($this->records($this->query($domain,'MX'),15) as $r) {
            if (preg_match('/^(\d+)\s+(\S+)$/D',$r['data'],$m)) $mx[$m[2] === '.' ? '.' : self::host($m[2])] = (int)$m[1];
        }
        if (isset($mx['.'])) return ['title'=>'SMTP-rapport','columns'=>['Controle','Resultaat','Details'],'rows'=>[['MX','—','Null MX: dit domein accepteert geen e-mail.']]];
        if (!$mx) throw new RuntimeException('Geen MX-records gevonden voor dit domein.');
        asort($mx);
        try { $client = self::host((string)gethostname()); }
        catch (InvalidArgumentException) { $client = 'diagnostic.invalid'; }
        $ehloCommand = 'EHLO '.$client;
        $rows = [];
        foreach (array_slice($mx,0,2,true) as $host=>$priority) {
            $s = null;
            try {
                $ip = $this->publicAddresses($host)[0];
                $rows[] = ['MX '.$priority,'',$host.' · '.$ip];
                $start = microtime(true);
                $s = $this->socket($host,$ip,25,true);
                $connected = microtime(true)-$start;
                [$code,$banner] = $this->smtpReply($s);
                if ($code !== 220) throw new RuntimeException('Geen SMTP 220-begroeting ontvangen.');
                $dnsStarted = microtime(true);
                $ptr = $this->ptr($ip);
                $forward = false;
                if ($ptr) {
                    try { $forward = in_array($ip,$this->publicAddresses(self::host($ptr)),true); }
                    catch (Throwable) {}
                }
                $dnsElapsed = microtime(true)-$dnsStarted;
                $bannerHost = strtolower(rtrim(explode(' ',$banner[0] ?? '',2)[0],'.'));
                $rows[] = ['SMTP Reverse DNS Mismatch',$forward?'OK':'Waarschuwing',$ip.' → '.($ptr ?: 'Geen PTR')];
                $valid = false;
                try { $valid = $ptr !== '' && self::host($ptr) === $ptr; } catch (InvalidArgumentException) {}
                $rows[] = ['SMTP Valid Hostname',$valid?'OK':'Waarschuwing',$ptr ?: 'PTR ontbreekt'];
                $rows[] = ['SMTP Banner Check',$ptr && $bannerHost === $ptr?'OK':'Waarschuwing',implode(' ',$banner)];
                $rows[] = ['SMTP Connection Time','OK',number_format($connected,3).' s'];
                [$ehlo,$features] = $this->smtpCommand($s,$ehloCommand);
                if ($ehlo !== 250) throw new RuntimeException('De server accepteerde EHLO niet.');
                $advertised = (bool)preg_grep('/^STARTTLS\b/i',$features);
                $encrypted = false;
                if ($advertised && $this->smtpCommand($s,'STARTTLS')[0] === 220) {
                    $encrypted = @stream_socket_enable_crypto($s,true,STREAM_CRYPTO_METHOD_TLS_CLIENT) === true;
                    if ($encrypted) $this->smtpCommand($s,$ehloCommand);
                }
                $elapsed = microtime(true)-$start-$dnsElapsed;
                $tlsSupported = $encrypted;
                if ($advertised && !$encrypted && $this->timeLeft() > .5) {
                    fclose($s); $s = null;
                    try {
                        $s = $this->socket($host,$ip,25,false);
                        if ($this->smtpReply($s)[0] === 220 && $this->smtpCommand($s,$ehloCommand)[0] === 250 && $this->smtpCommand($s,'STARTTLS')[0] === 220) {
                            $tlsSupported = @stream_socket_enable_crypto($s,true,STREAM_CRYPTO_METHOD_TLS_CLIENT) === true;
                        }
                    } catch (RuntimeException) {}
                }
                $rows[] = ['SMTP TLS',$tlsSupported?'OK':'Waarschuwing',$tlsSupported?'STARTTLS-handshake geslaagd.':($advertised?'STARTTLS aangeboden, handshake mislukt.':'STARTTLS ontbreekt.')];
                if ($advertised) $rows[] = ['SMTP TLS Certificate',$encrypted?'OK':'Waarschuwing',$encrypted?'Certificaatketen en MX-hostnaam geldig.':'Validatie van certificaatketen of MX-hostnaam mislukt.'];
                $rows[] = ['SMTP Transaction Time','OK',number_format($elapsed,3).' s · verbinding, begroeting, EHLO en TLS'];
                if (is_resource($s) && (!$advertised || $tlsSupported)) $this->smtpCommand($s,'QUIT');
            } catch (RuntimeException $e) { $rows[] = [$host,'Fail',$e->getMessage()]; }
            finally { if (is_resource($s)) fclose($s); }
        }
        $rows[] = ['SMTP Open Relay','—','Open-relaycontrole is niet uitgevoerd.'];
        return ['title'=>'SMTP-rapport','columns'=>['Controle','Resultaat','Details'],'rows'=>$rows];
    }


    /** A checked IPv4 or IPv6 address in its shortest form; [brackets] around IPv6 are allowed */
    public static function ipAddress(string $address): string
    {
        $address = trim($address);
        if (str_starts_with($address,'[') && str_ends_with($address,']')) $address = substr($address,1,-1);
        if (!filter_var($address,FILTER_VALIDATE_IP)) throw new InvalidArgumentException('Vul een geldig IPv4- of IPv6-adres in.');
        return inet_ntop(inet_pton($address));
    }

    /** Tool IP Lookup: network, place and reverse DNS of an address, from ipinfo.io and, when configured, ipapi.is */
    public function ipLookup(string $address): array
    {
        $ip = self::ipAddress($address);
        $rows = [['IP-adres',$ip],['Protocol',str_contains($ip,':')?'IPv6':'IPv4']];
        if (!self::publicIp($ip)) {
            return ['title'=>'IP Lookup','columns'=>['Gegeven','Waarde'],'rows'=>array_merge($rows,[['Classificatie','Privé of gereserveerd IP-adres']]),
                'note'=>'Voor dit adres bestaat geen publieke netwerklookup.'];
        }
        $source = 'https://ipinfo.io/'.rawurlencode($ip);
        $ptr = $this->ptr($ip);
        if ($ptr !== '') $rows[]=['Reverse DNS (PTR)',$ptr];
        try {
            [$code,$data] = $this->registrationJson($source.'/json',128_000);
            if ($code === 200 && is_array($data) && isset($data['ip']) && self::ipAddress($data['ip'])===$ip) {
                if (!empty($data['org']) && preg_match('/^(AS\d+)\s+(.+)$/D',$data['org'],$parts)) {
                    $rows[]=['ASN',$parts[1]];
                    $rows[]=['Netwerkorganisatie',$parts[2]];
                } elseif (!empty($data['org']) && is_string($data['org'])) {
                    $rows[]=['Netwerkorganisatie',$data['org']];
                }
                $labels=['hostname'=>'Hostnaam bij IPinfo','city'=>'Plaats','region'=>'Regio','country'=>'Landcode','postal'=>'Postcode',
                    'loc'=>'Coördinaten','timezone'=>'Tijdzone'];
                foreach ($labels as $key=>$label) if (is_string($data[$key] ?? null) && $data[$key]!=='') $rows[]=[$label,$data[$key]];
                if (isset($data['anycast']) && is_bool($data['anycast'])) $rows[]=['Anycast',$data['anycast']?'Ja':'Nee'];
                $rows[]=['Bron','IPinfo'];
            } else {
                $rows[]=['IPinfo',$code===429?'Tijdelijke zoeklimiet bereikt.':'Geen netwerkgegevens ontvangen.'];
            }
        } catch (RuntimeException|InvalidArgumentException $e) {
            $rows[]=['IPinfo','De gegevensbron is tijdelijk niet bereikbaar.'];
        }
        $ipapi = $this->ipApiRows($ip);
        $links = [['label'=>'Open bij IPinfo','href'=>$source]];
        if ($ipapi) {
            $rows = array_merge($rows,$ipapi);
            $links[] = ['label'=>'Open ipapi.is','href'=>'https://ipapi.is/'];
        }
        return ['title'=>'IP Lookup','columns'=>['Gegeven','Waarde'],'rows'=>$rows,
            'links'=>$links,'note'=>'Locatiegegevens zijn een schatting voor het IP-netwerk.'];
    }

    /**
     * Extra rows from ipapi.is, or [] without a key.
     * The key is in config.json {"key": "...", "daily_limit": 10} in a folder outside the website: MICROSCIENCE_IPAPI_DIR, or
     * .diagnose-ipapi next to the document root. usage.json there keeps the count and the answers of today, so an address is asked
     * once a day at most and the limit of the account is never passed. The key never reaches the page.
     */
    private function ipApiRows(string $ip): array
    {
        $docroot = realpath((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        $dir = getenv('MICROSCIENCE_IPAPI_DIR') ?: ($docroot ? dirname($docroot).'/.diagnose-ipapi' : '');
        if ($dir === '') return [];
        $config = json_decode((string)@file_get_contents($dir.'/config.json',false,null,0,4096),true);
        $key = $config['key'] ?? '';
        if (!is_string($key) || !preg_match('/^[A-Za-z0-9_.-]{1,256}$/D',$key)) return [];

        $unavailable = [['ipapi.is','De gegevensbron is tijdelijk niet bereikbaar.']];
        $lock = @fopen($dir.'/usage.lock','c');
        if (!$lock) return $unavailable;
        @chmod($dir.'/usage.lock',0600);
        try {
            if (!flock($lock,LOCK_EX|LOCK_NB)) return $unavailable;
            $statePath = $dir.'/usage.json';
            $date = gmdate('Y-m-d');
            $state = json_decode((string)@file_get_contents($statePath,false,null,0,524_288),true);
            if (($state['date'] ?? '') !== $date) $state = ['date'=>$date,'used'=>0,'rows'=>[]];
            if (isset($state['rows'][$ip])) return $state['rows'][$ip];
            $limit = max(1,min(100,(int)($config['daily_limit'] ?? 10)));
            if ($state['used'] >= $limit || ($state['retry_at'] ?? 0) > time()) {
                return [['ipapi.is','Tijdelijke zoeklimiet bereikt.']];
            }

            // Count every upstream attempt before sending it, including timeouts and rejected requests.
            $state['used']++;
            if (!self::writeIpApiState($statePath,$state)) return $unavailable;
            $result = $this->fetch('https://api.ipapi.is/?q='.rawurlencode($ip),128_000,
                ['Accept: application/json','X-API-Key: '.$key]);
            if (in_array($result['status'],[401,403,429],true)) {
                $state['retry_at'] = time()+3600;
                self::writeIpApiState($statePath,$state);
                return $result['status']===429 ? [['ipapi.is','Tijdelijke zoeklimiet bereikt.']] : $unavailable;
            }
            $data = json_decode($result['body'],true);
            if ($result['status']!==200 || $result['error']!=='' || !is_string($data['ip'] ?? null) || isset($data['docs'])
                || self::ipAddress($data['ip'])!==$ip) return $unavailable;

            $rows = [['Bron','ipapi.is']];
            $fields = ['IP-hostnaam bij ipapi.is'=>$data['hostname'] ?? null,'IP-register (RIR)'=>$data['rir'] ?? null,
                'IP-netwerkprefix'=>$data['company']['network'] ?? $data['asn']['route'] ?? null,
                'IP-netwerkhouder'=>$data['company']['name'] ?? null,'Land bij ipapi.is'=>$data['location']['country'] ?? null];
            foreach ($fields as $label=>$value) {
                if (is_string($value) && trim($value)!=='') {
                    $rows[] = [$label,preg_replace('/^(.{240}).*$/us','$1',str_replace($key,'[redacted]',preg_replace('/[\x00-\x1f\x7f]/',' ',$value)))];
                }
            }
            $flags = ['is_datacenter'=>'Datacenter','is_mobile'=>'Mobiel netwerk','is_satellite'=>'Satellietnetwerk',
                'is_vpn'=>'VPN','is_proxy'=>'Proxy','is_tor'=>'Tor','is_abuser'=>'Misbruiksignaal bij ipapi.is'];
            foreach ($flags as $field=>$label) {
                if (is_bool($data[$field] ?? null)) $rows[] = [$label,$data[$field]?'Ja':'Nee'];
            }
            if (is_int($data['asn']['asn'] ?? null) && $data['asn']['asn']>0) $rows[] = ['ASN (ipapi.is)','AS'.$data['asn']['asn']];
            $state['rows'][$ip] = $rows;
            self::writeIpApiState($statePath,$state);
            return $rows;
        } catch (RuntimeException|InvalidArgumentException $e) {
            return $unavailable;
        } finally {
            fclose($lock);
        }
    }

    /** Writes usage.json in one step: another request never reads half a file */
    private static function writeIpApiState(string $path,array $state): bool
    {
        $temp = @tempnam(dirname($path),'usage-');
        if ($temp===false) return false;
        try {
            $json = json_encode($state,JSON_INVALID_UTF8_SUBSTITUTE);
            return is_string($json) && @file_put_contents($temp,$json)===strlen($json) && @rename($temp,$path);
        } finally {
            if (is_file($temp)) @unlink($temp);
        }
    }

    /** A checked address of a page: http or https on its usual port, a public name, no login in it. Without a scheme it becomes https. */
    public static function url(string $url): string
    {
        if (strlen($url) > 1400 || preg_match('/[\x00-\x20\x7f\\\\]/',$url)) throw new InvalidArgumentException('Vul een geldige HTTP- of HTTPS-URL in.');
        if (!preg_match('~^[a-z][a-z0-9+.-]*://~i',$url)) $url = 'https://'.$url;
        $u = parse_url($url);
        if (!$u || !in_array($u['scheme'] ?? '',['http','https'],true) || isset($u['user']) || isset($u['pass'])
            || (isset($u['port']) && $u['port'] !== ($u['scheme']==='https'?443:80))) throw new InvalidArgumentException('Gebruik HTTP of HTTPS op de standaardpoort.');
        $host = self::host($u['host'] ?? '');
        return $u['scheme'].'://'.$host.($u['path'] ?? '/').(isset($u['query'])?'?'.$u['query']:'');
    }

    /** The full address of a link in a page, seen from the page it is in */
    public static function relative(string $url,string $base): string
    {
        $url = trim(explode('#',$url,2)[0]);
        if ($url === '') return $base;
        if (preg_match('/^[a-z][a-z0-9+.-]*:/i',$url)) return self::url($url);
        $u = parse_url($base);
        if (str_starts_with($url,'//')) return self::url($u['scheme'].':'.$url);
        $origin = $u['scheme'].'://'.$u['host'];
        $path = $u['path'] ?? '/';
        if ($url[0] === '?') return self::url($origin.$path.$url);
        if ($url[0] !== '/') $url = substr($path,0,(int)strrpos($path,'/')+1).$url;
        [$path,$query] = explode('?',$url,2)+[1=>null];
        $clean = [];
        foreach (explode('/',$path) as $part) {
            if ($part === '..') { if (count($clean)>1) array_pop($clean); }
            elseif ($part !== '.') $clean[] = $part;
        }
        return self::url($origin.implode('/',$clean).($query !== null?'?'.$query:''));
    }

    /**
     * One HTTP request without redirects, with its timing. The name is looked up first and the connection is fixed to that address:
     * DNS that changes in between (DNS rebinding) cannot lead it to another server.
     */
    private function fetch(string $url,int $limit,array $requestHeaders=[]): array
    {
        $u = parse_url(self::url($url));
        $before = microtime(true);
        $ip = $this->publicAddresses($u['host'])[0];
        $port = $u['scheme'] === 'https' ? 443 : 80;
        $pinned = str_contains($ip,':') ? "[$ip]" : $ip;
        $body = '';
        $received = 0;
        $headers = [];
        if ($this->timeLeft() < .2) throw new RuntimeException('Tijdslimiet bereikt.');
        $c = curl_init($url);
        curl_setopt_array($c,[CURLOPT_RESOLVE=>[$u['host'].":$port:$pinned"],CURLOPT_PROXY=>'',CURLOPT_FOLLOWLOCATION=>false,
            CURLOPT_PROTOCOLS=>CURLPROTO_HTTP|CURLPROTO_HTTPS,CURLOPT_CONNECTTIMEOUT_MS=>1500,
            CURLOPT_TIMEOUT_MS=>min(4200,(int)($this->timeLeft()*1000)),CURLOPT_ENCODING=>'',
            CURLOPT_USERAGENT=>'Microscience-Diagnose/1.0',CURLOPT_HTTPHEADER=>$requestHeaders,
            CURLOPT_HEADERFUNCTION=>static function($c,string $line) use(&$headers):int {
                if (str_contains($line,':')) { [$name,$value]=explode(':',$line,2); $headers[strtolower($name)]=substr(trim($value),0,1400); }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION=>static function($c,string $chunk) use(&$body,&$received,$limit):int {
                $received+=strlen($chunk);
                $body.=substr($chunk,0,max(0,$limit-strlen($body)));
                return $received>$limit?0:strlen($chunk);
            }]);
        curl_exec($c);
        $info = curl_getinfo($c);
        $error = $received > $limit ? 'Downloadlimiet bereikt' : curl_error($c);
        return ['url'=>$url,'status'=>$info['http_code'],'type'=>$info['content_type'] ?? '', 'headers'=>$headers,'body'=>$body,
            'bytes'=>(int)$info['size_download'],'at'=>$before,'dns'=>max(0,microtime(true)-$before-$info['total_time']),
            'connect'=>$info['connect_time'],'tls'=>(float)curl_getinfo($c,CURLINFO_APPCONNECT_TIME),
            'ttfb'=>$info['starttransfer_time'],'total'=>$info['total_time'],'protocol'=>match($info['http_version'] ?? 0) {CURL_HTTP_VERSION_1_0=>'http/1.0',CURL_HTTP_VERSION_1_1=>'http/1.1',3,4,5=>'h2',30,31=>'h3',default=>''},'error'=>$error];
    }

    /** fetch(), following at most four redirects; every step is a result of its own */
    private function download(string $url,int $limit): array
    {
        $hops = [];
        for ($i=0;$i<5;$i++) {
            $item = $this->fetch($url,$limit); $hops[]=$item;
            if ($item['status']<300 || $item['status']>=400 || !isset($item['headers']['location'])) break;
            $url = self::relative($item['headers']['location'],$url);
        }
        return $hops;
    }

    /** Loads the page in a browser, or without one: only fetches the page and what its HTML and CSS mention */
    public function page(string $url, string $folder): array
    {
        $url = self::url($url);
        $this->publicAddresses(parse_url($url, PHP_URL_HOST));
        $found = PageTest::run($url, $folder, $this->timeLeft()) ?? $this->crawl($url);
        $requests = $found['requests'];
        $documents = array_values(array_filter($requests, static fn(array $r): bool => $r['main']));
        $last = end($documents) ?: $requests[0];
        $advice = self::advice($requests);
        $weight = array_sum(array_column($advice, 'weight'));
        $score = $weight ? (int)round(array_sum(array_map(static fn(array $a): float => $a['score'] * $a['weight'], $advice)) / $weight) : 0;
        $browser = isset($found['scripts']);
        $note = 'Gemeten vanaf de server waarop deze tool draait'.($browser ? ', in Chromium met een venster van 1280 × 800 en een lege cache.' : '. Zonder browser: scripts zijn niet uitgevoerd.')
            .($browser && !$found['scripts'] ? ' JavaScript stond uit, omdat deze website niet op deze server staat; onderdelen die een script laadt ontbreken dus.' : '')
            .($found['complete'] ? '' : ' De limiet voor tijd, omvang of aantal requests is bereikt: de meting is niet volledig.')
            .' Het cijfer is een eigen telling en niet te vergelijken met dat van andere tools.';
        return ['title' => 'Paginatest', 'requests' => $requests, 'load' => $found['load'], 'paint' => $found['paint'], 'dom' => $found['dom'], 'shot' => $found['shot'],
            'bytes' => array_sum(array_column($requests, 'bytes')), 'status' => $last['status'], 'final' => $last['url'], 'reaction' => $last['status'] ? $last['wait'] : null,
            'score' => $score, 'grade' => self::grade($score), 'advice' => $advice, 'note' => $note];
    }

    /** A score of 0 to 100 as a letter */
    private static function grade(int $score): string
    {
        return match (true) {$score >= 90 => 'A', $score >= 80 => 'B', $score >= 70 => 'C', $score >= 60 => 'D', $score >= 50 => 'E', default => 'F'};
    }

    /** How long a browser may keep an answer, in seconds */
    private static function keeps(array $r): int
    {
        $cache = strtolower($r['cache']);
        if (str_contains($cache, 'no-store')) return 0;
        if (preg_match('/max-age\s*=\s*"?(\d+)/', $cache, $m)) return (int)$m[1];
        if (str_contains($cache, 'no-cache')) return 0;
        return max(0, (int)strtotime($r['expires']) - time());
    }

    /** What makes the page slow, worst first: a score of 0 to 100 for each point, with the files that cause it */
    public static function advice(array $requests): array
    {
        $line = static fn(float $value, float $good, float $bad): int => (int)round(max(0, min(1, ($bad - $value) / ($bad - $good))) * 100);
        $share = static fn(array $wrong, array $all): int => (int)round((1 - count($wrong) / count($all)) * 100);
        $number = static fn(float $n, int $digits = 0): string => number_format($n, $digits, ',', '.');
        $good = array_filter($requests, static fn(array $r): bool => $r['status'] === 200);
        $redirects = array_filter($requests, static fn(array $r): bool => in_array($r['status'], [301, 302, 303, 307, 308], true));
        // Something the page itself stopped, or that this tool left out, is not a fault of the website
        $broken = array_filter($requests, static fn(array $r): bool => $r['status'] >= 400 || ($r['status'] === 0 && !in_array($r['error'], ['', 'afgebroken door de pagina', 'niet opgehaald'], true)));
        $list = [];
        $add = static function (string $name, int $score, float $weight, string $text, array $files = []) use (&$list): void {
            $list[] = ['name' => $name, 'score' => $score, 'grade' => self::grade($score), 'weight' => $weight, 'text' => $text, 'files' => array_slice(array_values(array_column($files, 'url')), 0, 12), 'more' => max(0, count($files) - 12)];
        };

        $documents = array_values(array_filter($good, static fn(array $r): bool => $r['main']));
        if ($documents) {
            $wait = end($documents)['wait'];
            $add('Snelle serverreactie', $line($wait, 200, 1500), 2, 'De server deed er '.$number($wait).' ms over om de pagina te geven. Tot 200 ms is goed.');
        }
        $bytes = array_sum(array_column($requests, 'bytes'));
        $large = array_filter($good, static fn(array $r): bool => $r['bytes'] >= 200_000);
        usort($large, static fn(array $a, array $b): int => $b['bytes'] <=> $a['bytes']);
        $add('Pagina klein houden', $line($bytes, 1_000_000, 6_000_000), 2, 'De pagina is '.($bytes >= 1_000_000 ? $number($bytes / 1_000_000, 1).' MB' : $number(ceil($bytes / 1000)).' kB').'. Tot 1 MB is goed.'.($large ? ' De grootste bestanden staan hieronder.' : ''), $large);
        $text = array_filter($good, static fn(array $r): bool => $r['bytes'] > 1400 && preg_match('~^text/|javascript|json|xml~i', $r['mime']));
        if ($text) {
            $plain = array_filter($text, static fn(array $r): bool => $r['encoding'] === '');
            $add('Tekstbestanden comprimeren', $share($plain, $text), 2, $plain ? 'Zonder gzip of Brotli: '.count($plain).' van de '.count($text).' tekstbestanden.' : 'Alle tekstbestanden zijn gecomprimeerd.', $plain);
        }
        $fixed = array_filter($good, static fn(array $r): bool => in_array($r['type'], ['CSS', 'Script', 'Afbeelding', 'Lettertype'], true));
        if ($fixed) {
            $short = array_filter($fixed, static fn(array $r): bool => self::keeps($r) < 604_800);
            $add('Bestanden laten bewaren door de browser', $share($short, $fixed), 1.5, $short ? 'Korter dan een week te bewaren: '.count($short).' van de '.count($fixed).' vaste bestanden.' : 'Alle vaste bestanden mogen minstens een week worden bewaard.', $short);
        }
        $add('Geen mislukte requests', max(0, 100 - 25 * count($broken)), 1.5, $broken ? 'Mislukt: '.count($broken).'.' : 'Alles is geladen.', $broken);
        $add('Minder requests', $line(count($requests), 25, 125), 1, count($requests).' requests. Tot 25 is goed.');
        $add('Doorverwijzingen vermijden', max(0, 100 - 20 * count($redirects)), 1, $redirects ? 'Doorverwezen: '.count($redirects).'.' : 'Geen doorverwijzingen.', $redirects);
        $secure = array_filter($good, static fn(array $r): bool => $r['protocol'] !== '' && str_starts_with($r['url'], 'https:'));
        if ($secure) {
            $old = array_filter($secure, static fn(array $r): bool => str_starts_with(strtolower($r['protocol']), 'http/1'));
            $hosts = array_unique(array_map(static fn(array $r): string => (string)parse_url($r['url'], PHP_URL_HOST), $old));
            $add('HTTP/2 of nieuwer', $share($old, $secure), 1, $old ? 'Via HTTP/1.1: '.count($old).' van de '.count($secure).' bestanden, van '.implode(', ', array_slice($hosts, 0, 5)).(count($hosts) > 5 ? ' en andere' : '').'.' : 'Alle bestanden kwamen via HTTP/2 of nieuwer.');
        }
        $hosts = count(array_unique(array_map(static fn(array $r): string => strtolower((string)parse_url($r['url'], PHP_URL_HOST)), $requests)));
        $add('Weinig verschillende domeinen', max(0, min(100, 100 - 8 * ($hosts - 4))), .5, $hosts === 1 ? 'Alles komt van 1 domein.' : 'De bestanden komen van '.$hosts.' domeinen. Tot 4 is goed.');
        usort($list, static fn(array $a, array $b): int => $a['score'] <=> $b['score'] ?: $b['weight'] <=> $a['weight']);
        return $list;
    }

    /** The page test without a browser: the document and at most 34 files that its HTML and CSS name. Scripts are not run. */
    private function crawl(string $url): array
    {
        $start=microtime(true);
        $hops=$this->download($url,1_500_000);
        $page=end($hops);
        $queue=[];
        $add=static function(string $ref,string $base,string $type)use(&$queue):void {
            if (count($queue)>=180 || $ref==='' || $ref[0]==='#') return;
            try { $u=self::relative($ref,$base); }
            catch (InvalidArgumentException) { return; }
            $queue[$u] ??= $type;
        };
        if (str_contains(strtolower($page['type']),'html') && $page['body']!=='') {
            $dom=new DOMDocument();
            @$dom->loadHTML($page['body'],LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING);
            $base=$page['url'];
            $declared=$dom->getElementsByTagName('base')->item(0);
            if($declared && $declared->hasAttribute('href')) { try { $base=self::relative($declared->getAttribute('href'),$base); } catch (InvalidArgumentException) {} }
            $xpath=new DOMXPath($dom);
            foreach($xpath->query('//script[@src]|//img[@src]|//source[@src]|//video[@poster]|//iframe[@src]|//link[@href]') as $el) {
                $tag=$el->tagName;
                if($tag==='link' && !preg_match('/\b(stylesheet|icon|preload|modulepreload)\b/i',$el->getAttribute('rel'))) continue;
                $add($el->getAttribute($tag==='link'?'href':($tag==='video'?'poster':'src')),$base,$tag==='link'?'CSS / preload':$tag);
            }
            foreach($xpath->query('//img[@srcset]|//source[@srcset]') as $el) {
                $first=trim(explode(',',$el->getAttribute('srcset'),2)[0]);
                $add(preg_split('/\s+/', $first)[0]??'', $base, 'srcset');
            }
        }
        $items=[];$seen=[];
        foreach($hops as $item){$items[]=$item+['kind'=>'Document'];$seen[$item['url']]=true;}
        while($queue && count($items)<34 && $this->timeLeft()>.35) {
            $u=array_key_first($queue);$kind=$queue[$u];unset($queue[$u]);
            if(isset($seen[$u])) continue;
            $seen[$u]=true;
            try {
                foreach($this->download($u,450_000) as $r){
                    $items[]=$r+['kind'=>$kind];$seen[$r['url']]=true;
                    if(str_contains(strtolower($r['type']),'text/css') && preg_match_all('~url\(\s*["\']?([^"\'\s)]+)~i',$r['body'],$m))
                        foreach(array_slice($m[1],0,25) as $ref)$add($ref,$r['url'],'CSS-bron');
                    if(count($items)>=34) break;
                }
            } catch (RuntimeException|InvalidArgumentException $e) { $items[]=['url'=>$u,'kind'=>$kind,'status'=>0,'error'=>$e->getMessage()]; }
        }
        $requests=[];
        foreach($items as $r){
            $ms=static fn(string $k):int=>(int)round(($r[$k]??0)*1000);
            $mime=strtolower($r['type']??'');
            $type=match(true){$r['kind']==='Document'=>'HTML',str_contains($mime,'css')=>'CSS',str_contains($mime,'javascript')=>'Script',str_contains($mime,'font')=>'Lettertype',str_starts_with($mime,'image/')=>'Afbeelding',str_contains($mime,'html')=>'HTML',default=>'Overig'};
            $before=max($ms('connect'),$ms('tls'));
            $requests[]=['url'=>$r['url'],'type'=>$type,'status'=>(int)$r['status'],'bytes'=>$r['bytes']??0,'protocol'=>$r['protocol']??'','encoding'=>$r['headers']['content-encoding']??'','cache'=>$r['headers']['cache-control']??'',
                'expires'=>$r['headers']['expires']??'','mime'=>$mime,'main'=>$r['kind']==='Document','start'=>isset($r['at'])?(int)round(($r['at']-$start)*1000):0,'blocked'=>0,'connect'=>$ms('dns')+$ms('connect'),'ssl'=>max(0,$ms('tls')-$ms('connect')),
                'wait'=>max(0,$ms('ttfb')-$before),'receive'=>max(0,$ms('total')-$ms('ttfb')),'total'=>isset($r['total'])?$ms('dns')+$ms('total'):null,'error'=>$r['error']];
        }
        return ['requests'=>$requests,'load'=>(int)round((microtime(true)-$start)*1000),'dom'=>null,'paint'=>null,'shot'=>null,'complete'=>!$queue];
    }
}
