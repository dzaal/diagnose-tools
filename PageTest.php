<?php
declare(strict_types=1);

/**
 * Loads one page in headless Chromium, as a visitor's browser does: every request with its timing, and a picture.
 * The browser has no direct way to the network. It goes through a small proxy in this class, that only connects to
 * public addresses on port 80 and 443. So a page can not show anything of the server's own network.
 *
 * How it works: start() opens the proxy and starts the browser, measure() gives it commands over two pipes (the DevTools
 * protocol: JSON messages that end with a zero byte), pump() keeps browser and proxy going, event() collects what the browser
 * reports about each request, and stop() ends the browser and removes its folder.
 *
 * Needs Linux, proc_open and one of BROWSERS. Without them run() returns null and Diagnostics::crawl() does a simpler test.
 * On a server with RootPatrol the browser can be installed in Settings › Uptime monitor › Screenshots of outages.
 */
final class PageTest
{
    /** The first of these that exists is used */
    private const BROWSERS = ['/usr/lib64/chromium-browser/headless_shell', '/usr/bin/chromium-headless-shell', '/usr/lib/chromium/headless_shell', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'];
    private const WIDTH = 1280, HEIGHT = 800;
    /** Limits of one test: bytes received, requests, open connections, and bytes waiting per connection */
    private const MAX_BYTES = 40_000_000, MAX_REQUESTS = 400, MAX_LINKS = 250, BUFFER = 262_144;

    // The browser and the proxy
    /** @var resource|null */ private $process = null;
    /** @var resource */ private $in;
    /** @var resource */ private $out;
    /** @var resource */ private $proxy;
    private string $sending = '';      // commands that still have to go to the browser
    private string $receiving = '';    // the beginning of a message that is not complete yet
    private int $lastId = 0;
    private array $waiting = [];       // command ids whose answer is wanted
    private array $answers = [];
    private bool $gone = false;        // the browser stopped
    private array $links = [];         // connections of the browser through the proxy
    private array $addresses = [];     // host => checked public addresses
    private array $refused = [];       // host:port => why the proxy did not connect
    private int $bytes = 0;
    private float $deadline;

    // The measurement
    private string $session = '';      // the browser's id of the tab
    private string $frame = '';        // the page itself, not a frame in it
    private bool $recording = false;
    private array $requests = [];      // every request, in the order it was made
    private array $open = [];          // requests that are not finished: browser id => place in $requests
    private array $moments = [];       // name of a loading step => when the page reached it
    private bool $leftServer = false;  // the page went to a website elsewhere: again, without scripts

    /** $folder: of this one browser. $scripts: whether the page may run JavaScript. $seconds: for the whole test */
    private function __construct(private readonly string $folder, private readonly bool $scripts, float $seconds)
    {
        $this->deadline = microtime(true) + $seconds;
    }

    /**
     * The measured page, or null when this server has no usable browser.
     * Scripts only run for websites on this server: strangers can have any page opened here.
     */
    public static function run(string $url, string $folder, float $seconds): ?array
    {
        $end = microtime(true) + $seconds;
        $lock = @fopen($folder.'/browser.lock', 'c');
        if (!$lock) return null;
        try {
            for ($i = 0; !flock($lock, LOCK_EX | LOCK_NB); $i++) {
                if ($i >= 20) throw new RuntimeException('Er loopt al een paginatest. Probeer het over een paar seconden opnieuw.');
                usleep(250_000);
            }
            foreach (glob($folder.'/browser-*', GLOB_ONLYDIR) ?: [] as $old) self::remove($old);
            foreach (self::onThisServer((string)parse_url($url, PHP_URL_HOST)) ? [true, false] : [false] as $scripts) {
                $test = new self($folder.'/browser-'.bin2hex(random_bytes(6)), $scripts, $end - microtime(true));
                try { $result = $test->measure($url); } finally { $test->stop(); }
                if (!$test->leftServer) return $result;
            }
            return $result;
        } finally { fclose($lock); }
    }

    /**
     * Whether the website is on this server: its public addresses are the server's own, or the server's own DNS says so.
     * The second is for a website behind a service like Cloudflare; strangers can not add a name to that DNS.
     */
    private static function onThisServer(string $host): bool
    {
        $own = [];
        foreach (function_exists('net_get_interfaces') ? (@net_get_interfaces() ?: []) : [] as $card) foreach ($card['unicast'] ?? [] as $u) if (isset($u['address'])) $own[] = $u['address'];
        foreach ([self::lookup($host), preg_match('/^[a-z0-9_.-]{1,253}$/i', $host) ? (@gethostbynamel($host.'.') ?: []) : []] as $ips) if ($ips && !array_diff($ips, $own)) return true;
        return false;
    }

    /**
     * Public addresses of a name; none at all when one of them is not public.
     * Asks a public resolver: the server's own DNS can give another answer than visitors get.
     */
    private static function lookup(string $host): array
    {
        $host = trim($host, '[]');
        if (filter_var($host, FILTER_VALIDATE_IP)) $ips = [$host];
        elseif (!preg_match('/^[a-z0-9_.-]{1,253}$/i', $host)) return [];
        else $ips = self::resolve($host, 'A', 1) ?: self::resolve($host, 'AAAA', 28);
        foreach ($ips as $ip) if (!Diagnostics::publicIp($ip)) return [];
        return $ips;
    }

    /** One question to a public resolver over HTTPS; $code is the DNS number of the type */
    private static function resolve(string $host, string $type, int $code): array
    {
        static $c = null; // one connection for all names of the page
        $c ??= curl_init();
        foreach (['https://cloudflare-dns.com/dns-query' => 'cloudflare-dns.com:443:1.1.1.1', 'https://dns.google/resolve' => 'dns.google:443:8.8.8.8'] as $base => $pin) {
            curl_setopt_array($c, [CURLOPT_URL => $base.'?'.http_build_query(['name' => $host, 'type' => $type]), CURLOPT_HTTPHEADER => ['Accept: application/dns-json'], CURLOPT_RETURNTRANSFER => true,
                CURLOPT_RESOLVE => [$pin], CURLOPT_PROXY => '', CURLOPT_CONNECTTIMEOUT_MS => 900, CURLOPT_TIMEOUT_MS => 1800, CURLOPT_MAXFILESIZE => 65536]);
            $data = json_decode((string)curl_exec($c), true);
            if (isset($data['Status'])) return array_column(array_filter($data['Answer'] ?? [], static fn(array $r): bool => ($r['type'] ?? 0) === $code), 'data');
        }
        return [];
    }

    /** Removes a folder with everything in it; a link is removed, never followed */
    private static function remove(string $path): void
    {
        if (is_link($path) || !is_dir($path)) { @unlink($path); return; }
        foreach (@scandir($path) ?: [] as $name) if ($name !== '.' && $name !== '..') self::remove($path.'/'.$name);
        @rmdir($path);
    }

    /**
     * Starts the proxy and the browser; false when this server cannot do that. The browser gets an empty profile, no extensions,
     * no way around the proxy, a low priority and a time limit of its own.
     */
    private function start(): bool
    {
        if (!function_exists('proc_open') || DIRECTORY_SEPARATOR !== '/' || !@mkdir($this->folder, 0700)) return false;
        $proxy = @stream_socket_server('tcp://127.0.0.1:0');
        if (!$proxy) return false;
        stream_set_blocking($proxy, false);
        $this->proxy = $proxy;
        $options = ['--headless', '--remote-debugging-pipe', '--user-data-dir='.$this->folder, '--window-size='.self::WIDTH.','.self::HEIGHT,
            '--proxy-server=http://'.stream_socket_get_name($proxy, false), '--proxy-bypass-list=<-loopback>', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--disable-quic',
            '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--hide-scrollbars', '--mute-audio', '--disable-extensions', '--disable-sync', '--disable-background-networking',
            '--disable-component-update', '--disable-default-apps', '--disable-breakpad', '--disable-features=Translate,MediaRouter,OptimizationHints,WebUSB,WebBluetooth', '--deny-permission-prompts', '--lang=nl-NL'];
        if (!$this->scripts) $options[] = '--blink-settings=scriptEnabled=false';
        // The shell finds the browser (PHP may not look outside its own folders) and closes what the browser has no use for
        $shell = 'exec 5>&- 6>&- 7>&- 8>&- 9>&- </dev/null >/dev/null 2>&1; s=$1; shift; for b in '.implode(' ', self::BROWSERS).'; do [ -x "$b" ] && exec timeout -k 2 "$s" nice -n 10 "$b" "$@"; done; exit 127';
        $process = @proc_open(array_merge(['/bin/sh', '-c', $shell, 'sh', (string)(int)ceil($this->left() + 3)], $options, ['about:blank']),
            [3 => ['pipe', 'r'], 4 => ['pipe', 'w']], $pipes, $this->folder, ['HOME' => $this->folder, 'TMPDIR' => $this->folder, 'PATH' => '/usr/bin:/bin', 'LANG' => 'nl_NL.UTF-8']);
        if (!is_resource($process)) return false;
        $this->process = $process;
        [$this->in, $this->out] = [$pipes[3], $pipes[4]];
        stream_set_blocking($this->in, false);
        stream_set_blocking($this->out, false);
        return $this->ask('Browser.getVersion') !== null;
    }

    /** Ends the browser, if need be by force, and removes its folder */
    private function stop(): void
    {
        foreach ($this->links as $link) $this->drop($link);
        if (isset($this->proxy)) fclose($this->proxy);
        if ($this->process !== null) {
            fclose($this->in); fclose($this->out); // without this connection the browser stops by itself
            proc_terminate($this->process);
            for ($i = 0; $i < 30 && proc_get_status($this->process)['running']; $i++) usleep(50_000);
            if (proc_get_status($this->process)['running']) proc_terminate($this->process, 9);
            proc_close($this->process);
            $this->process = null;
        }
        self::remove($this->folder);
    }

    /** Seconds until the deadline, never below 0 */
    private function left(): float
    {
        return max(0.0, $this->deadline - microtime(true));
    }

    /** Puts a command in line for the browser and returns its number; $session: the tab or frame it is for */
    private function send(string $method, array $params = [], string $session = ''): int
    {
        $message = ['id' => ++$this->lastId, 'method' => $method, 'params' => (object)$params];
        if ($session !== '') $message['sessionId'] = $session;
        $this->sending .= json_encode($message, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE)."\0";
        return $this->lastId;
    }

    /** A command and its result; null when the browser gives an error or no answer in time */
    private function ask(string $method, array $params = [], string $session = '', float $seconds = 6): ?array
    {
        $id = $this->send($method, $params, $session);
        $this->waiting[$id] = true;
        $this->pump(fn(): bool => isset($this->answers[$id]), $seconds);
        $answer = $this->answers[$id] ?? null;
        unset($this->waiting[$id], $this->answers[$id]);
        return isset($answer['result']) ? $answer['result'] : null;
    }

    /** Loads the page: its requests, the loading steps and a picture. null: no usable browser. []: the page left this server (see run) */
    private function measure(string $url): ?array
    {
        if (!$this->start()) return null;
        $target = $this->ask('Target.createTarget', ['url' => 'about:blank', 'width' => self::WIDTH, 'height' => self::HEIGHT])['targetId'] ?? '';
        $this->session = $this->ask('Target.attachToTarget', ['targetId' => $target, 'flatten' => true])['sessionId'] ?? '';
        if ($this->session === '') return null;
        $agent = str_replace('Headless', '', (string)($this->ask('Browser.getVersion')['userAgent'] ?? 'Mozilla/5.0')).' Microscience-Diagnose/1.0';
        $this->send('Browser.setDownloadBehavior', ['behavior' => 'deny']);
        $this->prepare($this->session);
        $this->send('Page.enable', [], $this->session);
        $this->send('Page.setLifecycleEventsEnabled', ['enabled' => true], $this->session);
        $this->send('Emulation.setUserAgentOverride', ['userAgent' => $agent, 'acceptLanguage' => 'nl-NL,nl;q=0.9,en;q=0.7'], $this->session);
        $this->send('Emulation.setDeviceMetricsOverride', ['width' => self::WIDTH, 'height' => self::HEIGHT, 'deviceScaleFactor' => 1, 'mobile' => false], $this->session);
        $this->send('Fetch.enable', ['patterns' => [['urlPattern' => '*', 'resourceType' => 'Document']]], $this->session);
        $this->frame = $this->ask('Page.getFrameTree', [], $this->session)['frameTree']['frame']['id'] ?? '';
        if ($this->frame === '') return null;

        $this->recording = true;
        $id = $this->send('Page.navigate', ['url' => $url], $this->session);
        $this->waiting[$id] = true;
        $failed = fn(): bool => ($this->answers[$id]['result']['errorText'] ?? '') !== '' || $this->leftServer;
        $this->pump(fn(): bool => $failed() || isset($this->moments['load']), max(1, $this->left() - 3));
        if ($this->leftServer) return [];
        if ($failed()) throw new RuntimeException(self::reason((string)$this->answers[$id]['result']['errorText']));
        $loaded = isset($this->moments['load']);
        // What the page still fetches right after loading counts too; a page that never gets quiet is cut off
        if ($loaded) $this->pump(fn(): bool => isset($this->moments['networkIdle']) || !$this->open, min(2.5, max(.1, $this->left() - 3)));
        $this->pump(static fn(): bool => false, $this->scripts ? .5 : .15);
        $this->recording = false;
        if (!$this->requests) throw new RuntimeException('De pagina gaf geen antwoord.');
        if (!$loaded) $this->send('Page.stopLoading', [], $this->session);
        $shot = $this->ask('Page.captureScreenshot', ['format' => 'webp', 'quality' => 74], $this->session, min(5, max(1, $this->left())))['data'] ?? null;

        $first = min(array_column($this->requests, 'at'));
        $since = fn(string $name): ?int => isset($this->moments[$name]) ? max(0, (int)round(($this->moments[$name] - $first) * 1000)) : null;
        $requests = array_map(static function (array $r) use ($first): array {
            $r['start'] = max(0, (int)round(($r['at'] - $first) * 1000));
            unset($r['at'], $r['sent'], $r['headersAt']);
            return $r;
        }, array_values($this->requests));
        usort($requests, static fn(array $a, array $b): int => $a['start'] <=> $b['start']);
        return ['requests' => $requests, 'load' => $since('load'), 'dom' => $since('DOMContentLoaded'), 'paint' => $since('firstContentfulPaint'), 'shot' => is_string($shot) && preg_match('~^[A-Za-z0-9+/]+=*$~D', $shot) ? $shot : null,
            'scripts' => $this->scripts, 'complete' => $loaded && $this->bytes < self::MAX_BYTES && count($this->requests) < self::MAX_REQUESTS];
    }

    /** The browser's error code as a sentence */
    private static function reason(string $error): string
    {
        return match (true) {
            str_contains($error, 'ERR_CERT') || str_contains($error, 'ERR_SSL') => 'De browser vertrouwt de beveiligde verbinding niet',
            str_contains($error, 'TUNNEL') || str_contains($error, 'CONNECTION') || str_contains($error, 'EMPTY_RESPONSE') => 'De browser kreeg geen verbinding met de website',
            str_contains($error, 'TOO_MANY_REDIRECTS') => 'De website blijft doorverwijzen',
            str_contains($error, 'ABORTED') => 'Dit adres is een download, geen webpagina',
            default => 'De browser kon de pagina niet laden',
        }.' ('.preg_replace('/^net::/', '', $error).').';
    }

    /** Also for a frame or worker that the browser runs separately: its requests belong to the page */
    private function prepare(string $session): void
    {
        $this->send('Network.enable', [], $session);
        $this->send('Network.setCacheDisabled', ['cacheDisabled' => true], $session);
        if (!$this->scripts) $this->send('Emulation.setScriptExecutionDisabled', ['value' => true], $session);
        $this->send('Target.setAutoAttach', ['autoAttach' => true, 'waitForDebuggerOnStart' => true, 'flatten' => true], $session);
    }

    /** One report of the browser: a new frame, a redirect, a dialog, a loading step or something about a request */
    private function event(string $method, array $p, string $session): void
    {
        $key = $session.'/'.($p['requestId'] ?? '');
        switch ($method) {
            case 'Target.attachedToTarget':
                $child = (string)($p['sessionId'] ?? '');
                if ($child === '' || $child === $this->session) return;
                if ($this->session !== '') $this->prepare($child);
                $this->send('Runtime.runIfWaitingForDebugger', [], $child);
                return;
            case 'Fetch.requestPaused':
                // With scripts on, the page itself has to stay on this server: a redirect must not be a way in for others
                if ($this->scripts && ($p['frameId'] ?? '') === $this->frame && !self::onThisServer((string)parse_url((string)($p['request']['url'] ?? ''), PHP_URL_HOST))) {
                    $this->leftServer = $this->recording;
                    $this->send('Fetch.failRequest', ['requestId' => $p['requestId'], 'errorReason' => 'BlockedByClient'], $session);
                } else $this->send('Fetch.continueRequest', ['requestId' => $p['requestId']], $session);
                return;
            case 'Page.javascriptDialogOpening':
                $this->send('Page.handleJavaScriptDialog', ['accept' => false], $session);
                return;
            case 'Page.lifecycleEvent':
                if ($this->recording && ($p['frameId'] ?? '') === $this->frame && $session === $this->session) {
                    // A new document (a redirect by the page itself) starts the count again
                    if ($p['name'] === 'init') $this->moments = [];
                    $this->moments[$p['name']] ??= (float)$p['timestamp'];
                }
                return;
        }
        if (!$this->recording || !str_starts_with($method, 'Network.')) return;
        if ($method === 'Network.requestWillBeSent') {
            if (isset($p['redirectResponse'], $this->open[$key])) {
                $this->response($this->open[$key], $p['redirectResponse'], (string)($p['type'] ?? ''));
                $this->finish($key, (float)$p['timestamp'], (int)($p['redirectResponse']['encodedDataLength'] ?? 0));
            }
            $url = (string)($p['request']['url'] ?? '');
            if (!preg_match('~^(https?|wss?)://~i', $url) || count($this->requests) >= self::MAX_REQUESTS) return;
            $this->requests[] = ['at' => (float)$p['timestamp'], 'url' => mb_strcut($url, 0, 1400), 'type' => self::type((string)($p['type'] ?? ''), ''), 'status' => 0, 'bytes' => 0, 'protocol' => '', 'encoding' => '', 'cache' => '', 'expires' => '', 'mime' => '',
                'main' => ($p['type'] ?? '') === 'Document' && ($p['frameId'] ?? '') === $this->frame, 'blocked' => 0, 'connect' => 0, 'ssl' => 0, 'wait' => 0, 'receive' => 0, 'total' => null, 'error' => ''];
            $this->open[$key] = array_key_last($this->requests);
            return;
        }
        if (!isset($this->open[$key])) return;
        $n = $this->open[$key];
        if ($method === 'Network.responseReceived') $this->response($n, $p['response'] ?? [], (string)($p['type'] ?? ''));
        elseif ($method === 'Network.dataReceived') $this->requests[$n]['bytes'] += (int)($p['encodedDataLength'] ?? 0);
        elseif ($method === 'Network.loadingFinished') $this->finish($key, (float)$p['timestamp'], (int)($p['encodedDataLength'] ?? 0));
        elseif ($method === 'Network.loadingFailed') {
            $this->requests[$n]['error'] = $this->refusal($this->requests[$n]['url']) ?: (empty($p['canceled']) ? preg_replace('/^net::/', '', (string)($p['errorText'] ?? 'mislukt')) : 'afgebroken door de pagina');
            $this->finish($key, (float)$p['timestamp'], 0);
        }
    }

    /** Why this tool itself did not make the connection; '' when it did */
    private function refusal(string $url): string
    {
        $u = parse_url($url);
        return $this->refused[strtolower((string)($u['host'] ?? '')).':'.($u['port'] ?? (in_array(strtolower($u['scheme'] ?? ''), ['https', 'wss'], true) ? 443 : 80))] ?? '';
    }

    /** The kind of a request as the report names it */
    private static function type(string $type, string $mime): string
    {
        return match (true) {
            $type === 'Document' => 'HTML', $type === 'Stylesheet' => 'CSS', $type === 'Script' => 'Script', $type === 'Font' || str_contains($mime, 'font') => 'Lettertype',
            $type === 'Image' || str_starts_with($mime, 'image/') => 'Afbeelding', $type === 'Media' => 'Media', in_array($type, ['XHR', 'Fetch', 'EventSource', 'WebSocket', 'Ping'], true) => 'Data', default => 'Overig',
        };
    }

    /** The headers of an answer have arrived: status, type, protocol and timing of request $n */
    private function response(int $n, array $response, string $type): void
    {
        $r = &$this->requests[$n];
        $headers = array_change_key_case($response['headers'] ?? []);
        $r['status'] = (int)($response['status'] ?? 0);
        if (($why = $this->refusal($r['url'])) !== '') { $r['status'] = 0; $r['error'] = $why; }
        $r['type'] = self::type($type, strtolower((string)($response['mimeType'] ?? '')));
        $r['mime'] = substr((string)($response['mimeType'] ?? ''), 0, 80);
        $r['protocol'] = substr((string)($response['protocol'] ?? ''), 0, 12);
        $r['encoding'] = substr((string)($headers['content-encoding'] ?? ''), 0, 20);
        $r['cache'] = substr((string)($headers['cache-control'] ?? ''), 0, 160);
        $r['expires'] = substr((string)($headers['expires'] ?? ''), 0, 60);
        $t = $response['timing'] ?? null;
        if (!$t) return;
        $ms = static fn(float|int $v): int => max(0, (int)round($v));
        $secure = ($t['sslStart'] ?? -1) >= 0;
        $connects = ($t['connectStart'] ?? -1) >= 0;
        $begin = $connects ? $t['connectStart'] : $t['sendStart'];
        $r['blocked'] = $ms(($t['requestTime'] - $r['at']) * 1000 + $begin);
        $r['connect'] = $connects ? $ms(($secure ? $t['sslStart'] : $t['connectEnd']) - $t['connectStart']) : 0;
        $r['ssl'] = $secure ? $ms($t['sslEnd'] - $t['sslStart']) : 0;
        $r['wait'] = $ms($t['receiveHeadersEnd'] - $t['sendStart']);
        $r['headersAt'] = $t['requestTime'] + $t['receiveHeadersEnd'] / 1000;
    }

    /** A request is complete, or failed: size and total time */
    private function finish(string $key, float $at, int $bytes): void
    {
        $r = &$this->requests[$this->open[$key]];
        if ($bytes > 0) $r['bytes'] = $bytes;
        $r['receive'] = isset($r['headersAt']) ? max(0, (int)round(($at - $r['headersAt']) * 1000)) : 0;
        $r['total'] = max(0, (int)round(($at - $r['at']) * 1000));
        unset($this->open[$key]);
    }

    /** Keeps the browser and its connections going until something is ready or the time is up */
    private function pump(callable $ready, float $seconds): void
    {
        $end = min($this->deadline, microtime(true) + $seconds);
        while (!$this->gone && !$ready() && ($left = $end - microtime(true)) > 0) {
            $read = [$this->out, $this->proxy];
            $write = $this->sending !== '' ? [$this->in] : [];
            $except = null;
            foreach ($this->links as $id => $link) {
                if ($link->remote && !$link->connected && microtime(true) - $link->since > 4) { $this->drop($link); continue; }
                if (strlen($link->up) < self::BUFFER) $read[] = $link->client;
                if ($link->connected && !$link->ended && strlen($link->down) < self::BUFFER) $read[] = $link->remote;
                if ($link->remote && (!$link->connected || $link->up !== '')) $write[] = $link->remote;
                if ($link->down !== '') $write[] = $link->client;
            }
            if (@stream_select($read, $write, $except, 0, (int)(min(.1, $left) * 1_000_000)) === false) return;
            foreach ($write as $s) if ($s === $this->in) $this->sending = substr($this->sending, (int)@fwrite($s, $this->sending));
            foreach ($read as $s) {
                if ($s === $this->out) $this->listen();
                elseif ($s === $this->proxy) while (count($this->links) < self::MAX_LINKS && ($client = @stream_socket_accept($s, 0))) {
                    stream_set_blocking($client, false);
                    $this->links[(int)$client] = (object)['client' => $client, 'remote' => null, 'connected' => false, 'ended' => false, 'up' => '', 'down' => '', 'tunnel' => false, 'since' => microtime(true)];
                }
            }
            foreach ($this->links as $link) $this->serve($link, $read, $write);
        }
    }

    /** Reads what the browser sent and handles every complete message */
    private function listen(): void
    {
        $data = (string)@fread($this->out, 1_048_576);
        if ($data === '') { $this->gone = $this->gone || feof($this->out); return; }
        $this->receiving .= $data;
        if (strlen($this->receiving) > 24_000_000) { $this->gone = true; return; }
        if (!str_contains($data, "\0")) return;
        $messages = explode("\0", $this->receiving);
        $this->receiving = array_pop($messages);
        foreach ($messages as $raw) {
            $m = json_decode($raw, true);
            if (isset($m['id'])) { if (isset($this->waiting[$m['id']])) $this->answers[$m['id']] = $m; }
            elseif (isset($m['method'])) $this->event($m['method'], $m['params'] ?? [], (string)($m['sessionId'] ?? ''));
        }
    }

    /** Moves the data of one connection: browser → website and back. A new connection first goes through route() */
    private function serve(object $link, array $read, array $write): void
    {
        if (in_array($link->client, $read, true)) {
            $data = (string)@fread($link->client, 65536);
            if ($data === '' && feof($link->client)) { $this->drop($link); return; }
            $link->up .= $data;
        }
        if (!$link->remote) {
            if (($end = strpos($link->up, "\r\n\r\n")) !== false) $this->route($link, substr($link->up, 0, $end), substr($link->up, $end + 4));
            elseif (strlen($link->up) > 65536) $this->drop($link);
            return;
        }
        if (in_array($link->remote, $write, true)) {
            if (!$link->connected) {
                if (stream_socket_get_name($link->remote, true) === false) { $this->drop($link); return; }
                $link->connected = true;
                if ($link->tunnel) $link->down .= "HTTP/1.1 200 Connection established\r\n\r\n";
            }
            if ($link->up !== '') $link->up = substr($link->up, (int)@fwrite($link->remote, $link->up));
        }
        if ($link->connected && in_array($link->remote, $read, true)) {
            $data = (string)@fread($link->remote, 65536);
            $this->bytes += strlen($data);
            if ($this->bytes > self::MAX_BYTES) { $this->drop($link); return; }
            $link->down .= $data;
            if ($data === '' && feof($link->remote)) $link->ended = true;
        }
        if ($link->down !== '') {
            $sent = @fwrite($link->client, $link->down);
            if ($sent === false) { $this->drop($link); return; }
            $link->down = substr($link->down, $sent);
        }
        if ($link->ended && $link->down === '') $this->drop($link);
    }

    /** Where a connection of the browser goes: only to a public address, on the ports of a website */
    private function route(object $link, string $head, string $rest): void
    {
        $lines = explode("\r\n", $head);
        $path = '';
        if (preg_match('~^CONNECT (\[[0-9a-f:.]+\]|[^:\s]+):(\d+) HTTP/1\.[01]$~i', $lines[0], $m)) { $host = $m[1]; $port = (int)$m[2]; $link->tunnel = true; }
        elseif (preg_match('~^([A-Z]+) http://(\[[0-9a-f:.]+\]|[^:/?\s]+)(?::(\d+))?([/?]\S*)? (HTTP/1\.[01])$~i', $lines[0], $m)) {
            $host = $m[2]; $port = (int)($m[3] ?: 80); $path = $m[4] === '' || $m[4][0] === '?' ? '/'.$m[4] : $m[4];
        } else { $this->drop($link); return; }
        $host = strtolower($host);
        $ips = in_array($port, [80, 443], true) ? ($this->addresses[$host] ??= self::lookup($host)) : [];
        $ip = $ips[0] ?? null;
        $remote = $ip === null || $this->bytes > self::MAX_BYTES ? false
            : @stream_socket_client('tcp://'.(str_contains($ip, ':') ? "[$ip]" : $ip).':'.$port, $errno, $error, 4, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
        if (!$remote) {
            $this->refused[$host.':'.$port] = in_array($port, [80, 443], true) ? 'geen verbinding met een publiek adres' : 'niet opgehaald';
            @fwrite($link->client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            $this->drop($link);
            return;
        }
        stream_set_blocking($remote, false);
        $link->remote = $remote;
        $link->since = microtime(true);
        if ($link->tunnel) { $link->up = $rest; return; }
        // One request per connection: the next one may be for another website
        $keep = array_filter(array_slice($lines, 1), static fn(string $l): bool => !preg_match('/^(proxy-[a-z-]+|connection|keep-alive):/i', $l));
        $link->up = $m[1].' '.$path.' '.$m[5]."\r\n".implode("\r\n", $keep)."\r\nConnection: close\r\n\r\n".$rest;
    }

    /** Ends a connection on both sides */
    private function drop(object $link): void
    {
        unset($this->links[(int)$link->client]);
        if (is_resource($link->remote)) @fclose($link->remote);
        if (is_resource($link->client)) @fclose($link->client);
    }
}
