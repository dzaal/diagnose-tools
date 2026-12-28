<?php
declare(strict_types=1);

final class Diagnostics
{
    private array $dnsCache = [];
    private float $deadline;

    public function __construct()
    {
        $this->deadline = microtime(true) + 22;
    }

    public static function host(string $input): string
    {
        $name = strtolower(rtrim(trim($input), '.'));
        if (function_exists('idn_to_ascii')) $name = idn_to_ascii($name, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: '';
        if (strlen($name) > 253 || !preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)$/D', $name)) {
            throw new InvalidArgumentException('Vul een geldige publieke domeinnaam in.');
        }
        return $name;
    }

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

    private function timeLeft(): float
    {
        return max(0, $this->deadline - microtime(true));
    }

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

    private function records(array $result, int $type): array
    {
        return array_values(array_filter($result['Answer'] ?? [], static fn(array $rr): bool => ($rr['type'] ?? null) === $type));
    }

    private function publicAddresses(string $host): array
    {
        $ips = [];
        foreach (['A' => 1, 'AAAA' => 28] as $type => $code) {
            foreach ($this->records($this->query($host, $type), $code) as $rr) {
                if (!self::publicIp($rr['data'])) throw new RuntimeException('Dit adres verwijst naar een afgeschermd IP-adres.');
                $ips[] = $rr['data'];
            }
        }
        if (!$ips) throw new RuntimeException('Geen publiek IP-adres gevonden.');
        return array_values(array_unique($ips));
    }

    private static function status(?int $status): string
    {
        return match($status) {0 => 'NOERROR', 2 => 'SERVFAIL', 3 => 'NXDOMAIN', 5 => 'REFUSED', null => 'Geen antwoord', default => (string)$status};
    }

    /** TXT records in reading order: SPF first, the others alphabetically (Cloudflare quotes the text, Google does not always) */
    private static function sortTxt(array $records): array
    {
        $text = static fn(array $r): string => trim((string)$r['data'], "\" \t");
        $spf = static fn(string $t): int => preg_match('/^v=spf1(\s|$)/i', $t) ? 0 : 1;
        usort($records, static fn(array $a, array $b): int => [$spf($text($a)), strtolower($text($a))] <=> [$spf($text($b)), strtolower($text($b))]);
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

    public function dns(string $domain): array
    {
        $groups = [];
        foreach (['A'=>1,'AAAA'=>28,'CNAME'=>5,'NS'=>2,'SOA'=>6,'MX'=>15,'TXT'=>16,'CAA'=>257,'HTTPS'=>65,'DS'=>43,'DNSKEY'=>48] as $type => $code) {
            foreach (['cloudflare','google'] as $name) {
                $answer = $this->query($domain, $type, $name);
                $rr = $this->records($answer, $code);
                if ($type === 'TXT') $rr = self::sortTxt($rr);
                $groups[$name][] = [$type, self::status($answer['Status']), !empty($answer['AD']) ? 'Ja' : '—',
                    implode("\n", array_map(static fn(array $r): string => $r['name'] . ' · ' . $r['TTL'] . ' s · ' . $r['data'], $rr)) ?: '—'];
            }
        }
        // One table per resolver: the page shows them as tabs
        return ['title'=>'DNS-records', 'columns'=>['Type','Antwoord','DNSSEC AD','Waarde en TTL'],
            'groups'=>array_map(static fn(string $name): array => ['label'=>ucfirst($name), 'rows'=>$groups[$name]], array_keys($groups))];
    }

    private static function txt(string $value): string
    {
        if (!preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $value, $m)) return trim($value);
        return implode('', array_map('stripcslashes', $m[1]));
    }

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

    private function socket(string $host, string $ip, int $port, bool $verify)
    {
        if ($this->timeLeft() < .25) throw new RuntimeException('Tijdslimiet bereikt.');
        $ctx = stream_context_create(['ssl'=>['peer_name'=>$host,'SNI_enabled'=>true,'verify_peer'=>$verify,'verify_peer_name'=>$verify,
            'capture_peer_cert'=>true,'capture_peer_cert_chain'=>true,'disable_compression'=>true]]);
        $addr = str_contains($ip, ':') ? "[$ip]" : $ip;
        $socket = @stream_socket_client("tcp://$addr:$port",$errno,$error,min(3.0,$this->timeLeft()),STREAM_CLIENT_CONNECT,$ctx);
        if (!$socket) throw new RuntimeException('De verbinding kon niet worden geopend.');
        stream_set_timeout($socket,2);
        return $socket;
    }

    public function tls(string $host): array
    {
        $rows = [];
        $addresses = $this->publicAddresses($host);
        foreach (array_slice($addresses,0,3) as $ip) {
            try {
                $s = $this->socket($host,$ip,443,true);
                $trusted = @stream_socket_enable_crypto($s,true,STREAM_CRYPTO_METHOD_TLS_CLIENT) === true;
                if (!$trusted) {
                    fclose($s);
                    $s = $this->socket($host,$ip,443,false);
                    if (@stream_socket_enable_crypto($s,true,STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) { fclose($s); throw new RuntimeException('TLS-handshake mislukt.'); }
                }
                $options = stream_context_get_options($s)['ssl'];
                $cert = openssl_x509_parse($options['peer_certificate'] ?? '');
                $crypto = stream_get_meta_data($s)['crypto'] ?? [];
                $rows[] = ['Vertrouwen en hostnaam',$trusted ? 'Pass':'Fail',$ip.' · '.($trusted?'Certificaatketen en hostnaam geldig':'Validatie van keten of hostnaam mislukt')];
                $rows[] = ['Protocol en cipher','',($crypto['protocol'] ?? '—').' · '.($crypto['cipher_name'] ?? '—')];
                if (is_array($cert)) {
                    $rows[] = ['Onderwerp en uitgever','',($cert['subject']['CN'] ?? '—').' → '.($cert['issuer']['CN'] ?? '—')];
                    $rows[] = ['Geldigheid','',gmdate('Y-m-d H:i T',$cert['validFrom_time_t']).' – '.gmdate('Y-m-d H:i T',$cert['validTo_time_t'])];
                    $rows[] = ['Resterend','',floor(($cert['validTo_time_t']-time())/86400).' dagen'];
                    $rows[] = ['Certificaatnamen','',self::certificateNames($cert['extensions']['subjectAltName'] ?? '') ?: '—'];
                    $key = openssl_pkey_get_public($options['peer_certificate']);
                    $keyInfo = $key ? openssl_pkey_get_details($key) : false;
                    $rows[] = ['Sleutel en handtekening','',($keyInfo['bits'] ?? '—').' bits · '.($cert['signatureTypeSN'] ?? '—')];
                    $rows[] = ['SHA-256','',openssl_x509_fingerprint($options['peer_certificate'],'sha256')];
                    foreach ($options['peer_certificate_chain'] ?? [] as $k => $item) {
                        $chain = openssl_x509_parse($item);
                        $rows[] = ['Keten '.($k+1),'',($chain['subject']['CN'] ?? '—').' · '.($chain['issuer']['CN'] ?? '—')];
                    }
                }
                fclose($s);
            } catch (RuntimeException $e) { $rows[] = ['TLS op '.$ip,'Fail',$e->getMessage()]; }
        }
        foreach (['TLS 1.2'=>STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,'TLS 1.3'=>STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT] as $name=>$method) {
            $probe = null;
            try {
                $probe = $this->socket($host,$addresses[0],443,false);
                $ok = @stream_socket_enable_crypto($probe,true,$method) === true;
                $rows[] = [$name,$ok?'Pass':'—',$ok?'Handshake geslaagd op '.$addresses[0]:'Handshake niet gelukt op '.$addresses[0]];
            } catch (RuntimeException $e) { $rows[] = [$name,'—',$e->getMessage()]; }
            finally { if (is_resource($probe)) fclose($probe); }
        }
        return ['title'=>'SSL/TLS-rapport','columns'=>['Controle','Resultaat','Details'],'rows'=>$rows];
    }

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

    private function smtpCommand($s,string $command): array
    {
        fwrite($s,$command."\r\n");
        return $this->smtpReply($s);
    }

    private function ptr(string $ip): string
    {
        $reverse = str_contains($ip,':') ? implode('.',str_split(strrev(bin2hex(inet_pton($ip))))).'.ip6.arpa'
            : implode('.',array_reverse(explode('.',$ip))).'.in-addr.arpa';
        return strtolower(rtrim($this->records($this->query($reverse,'PTR'),12)[0]['data'] ?? '', '.'));
    }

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

    private function fetch(string $url,int $limit): array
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
            CURLOPT_USERAGENT=>'Microscience-Diagnose/1.0',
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
            'ttfb'=>$info['starttransfer_time'],'total'=>$info['total_time'],'error'=>$error];
    }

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

    public function page(string $url): array
    {
        $start=microtime(true);
        $hops=$this->download(self::url($url),1_500_000);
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
        $rows=[];$timings=[];$total=0;
        foreach($items as $r){
            $total+=$r['bytes']??0;
            $timings[]=isset($r['at'])?round(($r['at']-$start)*1000):null;
            $metric=static fn($k)=>isset($r[$k])?round($r[$k]*1000).' ms':'—';
            $rows[]=[$r['kind'], $r['url'], $r['status']?:'—',isset($r['bytes'])?number_format($r['bytes']).' B':'—',
                $metric('dns'),$metric('connect'),$metric('tls'),$metric('ttfb'),$metric('total'),$r['error']];
        }
        $t=number_format(microtime(true)-$start,2);
        return ['title'=>'Paginatest','columns'=>['Type','URL','HTTP','Transfer','DNS','Connect','TLS','TTFB','Totaal','Details'],'rows'=>$rows,'timings'=>$timings,
            'summary'=>[['Requests',count($items)],['Transfer',number_format($total).' B'],['Meetduur',$t.' s'],['Documentstatus',$page['status']?:'—']],
            'note'=>'Metingen vanaf deze server. De waterval bevat het document, doorverwijzingen en gevonden statische bronnen. De test voert geen JavaScript uit.'.($queue?' De limiet voor tijd of aantal requests is bereikt.':'')];
    }
}
