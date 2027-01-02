<?php
/**
 * Diagnose Tools: DNS, WHOIS, SSL/TLS, DMARC, SMTP, page test and IP lookup on one page.
 * https://github.com/dzaal/diagnose-tools · on a RootPatrol status website this folder is placed by RootPatrol and replaced on
 * every update: changes made here are lost.
 *
 * This file answers every request:
 *   GET  /diagnostics/                 the page with the form (also as the front page of the status website)
 *   GET  /dns/example.com              the page with that name filled in
 *   GET  /dns/example.com/<id>         a shared report; also /ssl /dmarc /smtp /whois /paginatest /ip
 *   POST {"tool": …, "target": …}      runs one measurement and answers in JSON
 *   POST {"action": "share", "draft"}  makes the link of a finished measurement
 *   ?lang=nl, ?lang=en                 chooses the language
 *
 * The other files: Diagnostics.php (the measurements), PageTest.php (the browser of the page test), Reports.php (shared
 * reports), Language.php (Dutch and English), Site.php (host name, name and logo).
 *
 * The page itself is one file without libraries: PHP on top, then the styles, the HTML and the script that draws the reports.
 * Everything a measurement returns is put in the page as text, never as HTML.
 */
declare(strict_types=1);

// The classes use PHP 8.2; an older version would stop with an error halfway
if (PHP_VERSION_ID < 80200 || !extension_loaded('curl') || !extension_loaded('openssl')) { http_response_code(503); exit('Diagnose Tools needs PHP 8.2 or newer with cURL and OpenSSL.'); }

require __DIR__.'/Site.php';
// Only on the status website itself, and only while the tools are switched on in RootPatrol
if (!Site::open((string)($_SERVER['HTTP_HOST'] ?? ''))) { http_response_code(404); exit; }
require __DIR__.'/Diagnostics.php';
require __DIR__.'/Reports.php';
require __DIR__.'/Language.php';

$language=Language::choose($_GET,$_COOKIE,Site::language());
header('Content-Language: '.$language);
$label=static fn(string $text): string=>htmlspecialchars(Language::text($text,$language),ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
require __DIR__.'/PageTest.php';

$brand=Site::brand();

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex');

/** The folder for the request counter and for the browser's temporary files */
function workFolder(): string
{
    $folder = Site::privateFolder('microscience-diagnose');
    if ($folder === null && ($data = Site::dataFolder()) !== null && Site::own($data)) $folder = $data;
    return $folder ?? throw new RuntimeException('De werkmap is niet beschikbaar.');
}

/**
 * Counts this request and says whether it may go on: 12 points a minute for one visitor, 36 for everybody together.
 * A lookup costs 1 point, a page test 2: it starts a browser. Addresses are only kept as a hash, for a minute.
 */
function allowedRequest(int $cost): bool
{
    $folder = workFolder();
    $file = $folder.'/limits.json';
    if (is_link($file)) return false;
    $fp = @fopen($file,'c+');
    if (!$fp || !flock($fp,LOCK_EX)) return false;
    try {
        $now = time();
        $id = hash('sha256',(string)($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
        $state = json_decode(stream_get_contents($fp),true) ?: [];
        $state = array_values(array_filter($state,static fn(array $r):bool=>$r[0]>$now-60));
        $own = count(array_filter($state,static fn(array $r):bool=>$r[1]===$id));
        if ($own+$cost>12 || count($state)+$cost>36) return false;
        array_push($state,...array_fill(0,$cost,[$now,$id]));
        rewind($fp);
        return ftruncate($fp,0) && fwrite($fp,json_encode($state))!==false;
    } finally { fclose($fp); }
}

// ── A measurement or a new link: the answer is JSON ──
if (($_SERVER['REQUEST_METHOD'] ?? '')==='POST') {
    header('Content-Type: application/json; charset=utf-8');
    try {
        // Only the form on this page: another website cannot let its visitors measure here
        if (($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '')==='cross-site' || !str_starts_with(strtolower((string)($_SERVER['CONTENT_TYPE'] ?? '')),'application/json')) {
            http_response_code(415);
            throw new InvalidArgumentException('Gebruik het diagnoseformulier.');
        }
        $input=json_decode(file_get_contents('php://input',false,null,0,4096),true);
        if (is_array($input) && ($input['action'] ?? '')==='share') {
            $link = is_string($input['draft'] ?? null) ? (new Reports())->publish($input['draft']) : null;
            if (!$link) { http_response_code(404); throw new RuntimeException('Deze meting kan niet meer worden gedeeld. Voer de meting opnieuw uit.'); }
            echo json_encode(['ok'=>true,'path'=>$link],JSON_THROW_ON_ERROR);
            exit;
        }
        if (!is_array($input) || !is_string($input['target']??null) || !is_string($input['tool']??null)) throw new InvalidArgumentException('Vul een domeinnaam of URL in.');
        if (!in_array($input['tool'],['dns','tls','dmarc','smtp','page','whois','ip'],true)) throw new InvalidArgumentException('Kies een diagnosetool.');
        // From here on $target is a checked name, address or URL
        $target=match($input['tool']) {
            'page'=>Diagnostics::url(trim($input['target'])),
            'ip'=>Diagnostics::ipAddress($input['target']),
            default=>Diagnostics::host($input['target'])
        };
        if(!allowedRequest($input['tool']==='page'?2:1)){ http_response_code(429); throw new RuntimeException('De tijdelijke limiet is bereikt. Probeer het over een minuut opnieuw.'); }
        $d=new Diagnostics();
        $result=match($input['tool']){
            'dns'=>$d->dns($target), 'whois'=>$d->whois($target), 'ip'=>$d->ipLookup($target), 'tls'=>$d->tls($target), 'dmarc'=>$d->dmarc($target), 'smtp'=>$d->smtp($target), 'page'=>$d->page($target,workFolder())
        };
        $draft=(new Reports())->draft($input['tool'],$target,$result);
        echo json_encode(Language::report(['ok'=>true,'target'=>$target,'draft'=>$draft,'measured'=>time()]+$result,$language),JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (InvalidArgumentException|RuntimeException $e) {
        if (http_response_code()===200 || http_response_code()===false) http_response_code(422);
        echo json_encode(['error'=>Language::text($e->getMessage(),$language)],JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (Throwable) {
        http_response_code(500);
        echo json_encode(['error'=>Language::text('De meting kon niet worden afgerond.',$language)]);
    }
    exit;
}
if (($_SERVER['REQUEST_METHOD']??'GET')!=='GET' && ($_SERVER['REQUEST_METHOD']??'')!=='HEAD') { http_response_code(405); exit; }
// ── The page ──
// report_route: a web server that rewrites /dns/… itself can give the address in this parameter
$requestPath = parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$routedPath = is_string($_GET['report_route'] ?? null) ? $_GET['report_route'] : $requestPath;
$route = is_string($routedPath) ? Reports::route($routedPath) : null;
$scriptPath = (string)($_SERVER['SCRIPT_NAME'] ?? '');
$visitorIp = filter_var((string)($_SERVER['REMOTE_ADDR'] ?? ''), FILTER_VALIDATE_IP) ?: '';
// Where the script sends its requests: this file. When another file includes it (the front page of the status website), its own address
$endpoint = realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) !== __FILE__ ? '/'.basename(__DIR__).'/index.php' : (str_ends_with($scriptPath,'/index.php') ? $scriptPath : '/');
// Everything the script needs to know; strings has the translations
$pageState = ['language'=>$language,'strings'=>$language==='en'?Language::EN:[],'endpoint'=>$endpoint, 'route'=>$route, 'report'=>null, 'visitorIp'=>$visitorIp];
if (!$route && is_string($routedPath) && preg_match('~^/(?:diagnostics/)?(?:dns|ssl|dmarc|smtp|whois|paginatest|ip)/~D',$routedPath)) {
    http_response_code(404);
    $pageState['error']=Language::text('Ongeldige deellink.',$language);
}
if ($route && $route['id'] !== '') {
    $saved=(new Reports())->load($route);
    if ($saved) {
        $pageState['report']=Language::report(['target'=>$saved['target'],'measured'=>$saved['measured'],'shared'=>true]+$saved['report'],$language);
    } else {
        http_response_code(404);
        $pageState['error']=Language::text('Dit gedeelde rapport is verlopen of niet beschikbaar.',$language);
    }
}
// Only the script and styles of this page run. Pictures: the logo and the screenshot of a page test; frames: the map of an IP address
$nonce=base64_encode(random_bytes(18));
$logoHost=preg_match('~^https://[a-z0-9.-]+~',$brand['logo'],$m)?' '.$m[0]:'';
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'; img-src data:$logoHost; frame-src https://www.openstreetmap.org https://openstreetmap.org; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="<?= $language ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= $label('Diagnosetools') ?> · <?= htmlspecialchars($brand['name']!==''?$brand['name']:'RootPatrol',ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8') ?></title>
<style nonce="<?= $nonce ?>">
:root{color-scheme:light;--paper:#edf5f5;--sheet:#fff;--ink:#10243f;--muted:#52647c;--line:#d5dfec;--blue:#1749a8;--teal:#16867f;--light:#e9f1ff;--green:#006646;--red:#a0222c;--orange:#875101}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:var(--blue)}.shell{width:min(1160px,100% - 48px);margin:auto}header{border-bottom:1px solid var(--line);background:var(--sheet)}.top{min-height:72px;display:flex;align-items:center;justify-content:space-between;gap:12px}.brand{display:flex;align-items:center;gap:12px;font-weight:720;letter-spacing:-.03em}.mark{width:26px;height:26px;border:2px solid var(--blue);border-radius:8px;display:grid;place-items:center}.mark:after{content:"";width:10px;height:10px;background:var(--blue);border-radius:4px;box-shadow:4px 4px 0 #c0d2f6}.source{font-size:.875rem;text-decoration:none}.source:hover{text-decoration:underline}main{padding:60px 0 64px}h1{font-size:clamp(2.5rem,5vw,4.6rem);line-height:1;letter-spacing:-.065em;margin:0 0 12px}h2{font-size:1.55rem;letter-spacing:-.035em;margin:0}.lead{color:var(--muted);max-width:60ch;margin:0 0 36px}.surface{background:var(--sheet);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 34px #142b5710;overflow:hidden}.tabs{display:flex;flex-wrap:wrap;gap:0;padding:0 22px;border-bottom:1px solid var(--line)}.tabs button{border:0;border-bottom:3px solid transparent;background:transparent;color:var(--muted);padding:16px 15px 13px;font:inherit;font-weight:650;cursor:pointer}.tabs button[aria-pressed=true]{border-bottom-color:var(--blue);color:var(--blue)}button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid var(--blue);outline-offset:3px}.subtabs{display:flex;flex-wrap:wrap;margin-top:14px;border-bottom:1px solid var(--line)}.subtabs button{border:0;border-bottom:3px solid transparent;background:transparent;color:var(--muted);padding:10px 15px 8px;font:inherit;font-weight:650;cursor:pointer}.subtabs button[aria-selected=true]{border-bottom-color:var(--blue);color:var(--blue)}form{padding:24px}.form-line{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:start}label{display:block;font-weight:650;margin-bottom:8px}input{width:100%;min-width:0;padding:13px 15px;border:1px solid #aebed4;border-radius:8px;background:#fcfdff;color:var(--ink);font:inherit}.submit{background:var(--blue);color:#fff;border:1px solid var(--blue);border-radius:8px;padding:13px 20px;font:inherit;font-weight:700;cursor:pointer}.submit:disabled{opacity:.62;cursor:wait}.hint{color:var(--muted);font-size:.91rem;margin:10px 0 0}#status{min-height:1.5em;margin:20px 0 0;color:var(--muted)}#status.error{color:var(--red)}#result{margin-top:24px}.result-head{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap}.target{font-size:.9rem;overflow-wrap:anywhere;color:var(--muted);font-family:ui-monospace,Consolas,monospace}.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--sheet);margin:14px 0}.table-wrap table{border-collapse:collapse;width:100%;font-size:.88rem}.table-wrap th{color:#314861;background:#eaf0f8}.table-wrap th,.table-wrap td{text-align:left;padding:10px 13px;border-bottom:1px solid var(--line);vertical-align:top}.table-wrap td{white-space:pre-wrap;overflow-wrap:anywhere;min-width:95px}.table-wrap td:last-child{min-width:200px}.report{margin:14px 0}.report-top{padding:18px 22px;background:#eaf0f8;border-bottom:1px solid var(--line)}.report-top p{margin:0}.report-top .verdict{font-size:1.2rem;font-weight:650;overflow-wrap:anywhere}.report-top .meta{color:var(--muted);font-size:.86rem;overflow-wrap:anywhere}
.expiry{display:grid;grid-template-columns:auto 1fr;gap:22px;padding:22px}.days{min-width:112px;padding:12px 14px;border:1px solid #bfe0d2;border-radius:10px;background:#e9f7f1;color:var(--green);text-align:center;align-self:start}.days b{display:block;font-size:2.7rem;line-height:1.05;letter-spacing:-.05em}.days span{font-size:.78rem;font-weight:650}.days.warn{border-color:#ecd3a4;background:#fff6e4;color:var(--orange)}.days.fail{border-color:#ecc3c6;background:#fdeff0;color:var(--red)}
.until{margin:0 0 12px;font-weight:650}.until small{font-weight:400;font-size:.86rem;color:var(--muted)}.life{position:relative;height:9px;border-radius:5px;background:var(--light);overflow:hidden}.life i{position:absolute;inset:0 auto 0 0;background:var(--blue)}.life u{position:absolute;inset:0 0 0 auto;background:repeating-linear-gradient(135deg,#f0c36a 0 5px,#fbe7bf 5px 10px)}.life-key{margin:5px 0 12px;text-align:right;font-size:.78rem;color:var(--muted)}
.facts{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:0}.facts div{border:1px solid var(--line);border-radius:8px;padding:8px 12px}.report dt{font-size:.8rem;color:var(--muted)}.report dd{margin:0;font-weight:650;overflow-wrap:anywhere;white-space:pre-line}.report dd.code{font-family:ui-monospace,Consolas,monospace;font-size:.84rem;font-weight:400}
.checks{list-style:none;margin:0;padding:0 22px 20px;display:grid;gap:8px}.checks li{display:flex;gap:10px;align-items:baseline}.badge{flex:none;display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;font-size:.8rem;font-weight:750;background:#e2f3ec;color:var(--green)}.badge.warn{background:#fdefd3;color:var(--orange)}.badge.fail{background:#fbe0e2;color:var(--red)}.badge.none{background:#e6ebf2;color:var(--muted)}
.report h3{margin:0;padding:11px 22px;background:#eaf0f8;border-block:1px solid var(--line);font-size:1rem}.details{display:grid;grid-template-columns:1fr 1fr;gap:16px 28px;margin:0;padding:18px 22px}.details .wide{grid-column:1/-1}.details dd small{display:block;font-weight:400;color:var(--muted);font-size:.84rem}
.chain{list-style:none;margin:0;padding:18px 22px;display:grid;gap:18px}.chain li{display:grid;grid-template-columns:1fr auto;gap:4px 16px;align-items:center;border-left:3px solid var(--blue);padding-left:14px}.chain li.root{border-color:var(--green)}.chain .role{font-size:.78rem;font-weight:700;color:var(--blue)}.chain .root .role{color:var(--green)}.chain p{margin:0;overflow-wrap:anywhere}.chain .sub{color:var(--muted);font-size:.86rem}.chain .acts{display:flex;gap:6px}.acts button{border:1px solid #aebed4;border-radius:7px;background:var(--sheet);color:var(--blue);padding:5px 11px;font:inherit;font-size:.84rem;font-weight:650;cursor:pointer}.chain-end{margin:0;padding:0 22px 18px;color:var(--muted);font-size:.86rem}
.protocols{list-style:none;margin:0;padding:18px 22px;display:grid;grid-template-columns:1fr 1fr;gap:12px}.protocols li{border:1px solid var(--line);border-radius:10px;padding:11px 14px;display:flex;gap:11px}.protocols li.fail{border-color:#ecc3c6;background:#fdf4f4;color:inherit;font-weight:400}.protocols b{display:block}.protocols span:last-child{font-size:.88rem;color:var(--muted)}.unreached{margin:14px 0 0;color:var(--red)}
.names{list-style:none;margin:0;padding:0;columns:13rem;column-gap:28px;white-space:normal}.names li{break-inside:avoid;padding:1px 0;font-weight:400}.table-wrap tr:last-child td{border-bottom:0}.pass{color:var(--green);font-weight:750}.fail{color:var(--red);font-weight:750}.warn{color:var(--orange);font-weight:750}
.intro{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,6fr);gap:22px;padding:22px}.intro.no-shot{grid-template-columns:1fr}.shot{padding:0;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:var(--light);cursor:zoom-in;align-self:start;line-height:0}.shot img,.large img{width:100%;height:auto;display:block}.large{width:min(1280px,94vw);max-width:none;padding:0;border:0;border-radius:12px;background:var(--sheet)}.large::backdrop{background:#0d1a30b8}.large button{margin:12px;border:1px solid #aebed4;border-radius:7px;background:var(--sheet);color:var(--blue);padding:7px 14px;font:inherit;font-weight:650;cursor:pointer}
.tiles{display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin:0}.no-shot .tiles{grid-template-columns:repeat(3,1fr)}.tiles div{border:1px solid var(--line);border-radius:8px;padding:10px 14px}.report .tiles dd{font-size:1.5rem;font-weight:700;letter-spacing:-.02em}.grade{display:inline-grid;place-items:center;min-width:1.7em;height:1.7em;border-radius:6px;color:#fff;font-weight:750;font-size:.86em;background:var(--muted);flex:none}.grade.good{background:var(--green)}.grade.fair{background:var(--orange)}.grade.poor{background:var(--red)}
.advice{padding:6px 22px}.point{border-bottom:1px solid var(--line)}.point:last-child{border-bottom:0}.point-head{display:grid;grid-template-columns:auto 2.2em 1fr;gap:12px;align-items:center;padding:11px 0}summary{cursor:pointer}summary:focus-visible,select:focus-visible{outline:2px solid var(--blue);outline-offset:2px}.point summary{list-style:none;grid-template-columns:auto 2.2em 1fr auto}.point summary::-webkit-details-marker,.req summary::-webkit-details-marker{display:none}.point summary:after{content:"Toon bestanden";color:var(--blue);font-size:.84rem;font-weight:650}.point[open] summary:after{content:"Verberg"}.point p{margin:0;color:var(--muted);font-size:.9rem}.points{font-variant-numeric:tabular-nums;font-weight:650}.point ul{margin:0 0 14px;padding:0 0 0 82px;font-size:.84rem;overflow-wrap:anywhere;color:var(--muted)}
.split{display:grid;grid-template-columns:1fr 1fr;gap:24px 34px;padding:18px 22px}.split h4{margin:0 0 6px;font-size:.92rem}.shares{width:100%;border-collapse:collapse;font-size:.86rem;font-variant-numeric:tabular-nums}.shares th{text-align:left;font-weight:400;overflow-wrap:anywhere;padding:5px 10px 5px 0}.shares td{text-align:right;white-space:nowrap;padding:5px 0 5px 10px}.shares tr{border-bottom:1px solid var(--line)}.shares .share{width:28%}.shares i{display:block;height:8px;min-width:2px;border-radius:4px;background:var(--blue)}
.files{padding:18px 22px}.file-tools{display:grid;grid-template-columns:200px minmax(0,320px);gap:14px}.file-tools label{font-size:.82rem;margin-bottom:4px}.file-tools input,select{width:100%;padding:8px 11px;border:1px solid #aebed4;border-radius:8px;background:#fcfdff;color:var(--ink);font:inherit;font-size:.92rem;height:42px}.legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin:14px 0 8px;font-size:.82rem;color:var(--muted)}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
.legend .line{width:2px;height:12px;vertical-align:-2px;background:var(--red)}.axis{display:grid;grid-template-columns:3em minmax(0,240px) 86px 66px minmax(60px,1fr) 64px;gap:10px;font-size:.76rem;color:var(--muted);padding-bottom:3px}.axis div{grid-column:5;display:flex;justify-content:space-between;font-variant-numeric:tabular-nums}.req{border-top:1px solid var(--line)}.req summary{list-style:none;display:grid;grid-template-columns:3em minmax(0,240px) 86px 66px minmax(60px,1fr) 64px;gap:10px;align-items:center;padding:6px 0;font-size:.84rem}.req summary:hover{background:var(--light)}.req svg{width:100%;height:14px;display:block;background:var(--light);border-radius:3px}.req-name{overflow:hidden}.req-name b,.req-name small{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.req-name b{font-weight:600}.req-name small,.req-type{color:var(--muted)}.req-size,.req-time{text-align:right;font-variant-numeric:tabular-nums}.code{font-weight:700;font-variant-numeric:tabular-nums}.code.good{color:var(--green)}.code.fair{color:var(--orange)}.code.poor{color:var(--red)}.req-facts{display:grid;grid-template-columns:repeat(4,1fr);gap:10px 18px;margin:0;padding:10px 0 16px 3.6em;font-size:.86rem}.req-facts .wide{grid-column:1/-1}.report .req-facts dd{font-weight:400}.more{margin-top:14px;border:1px solid #aebed4;border-radius:7px;background:var(--sheet);color:var(--blue);padding:8px 15px;font:inherit;font-weight:650;cursor:pointer}
@media(max-width:820px){.axis{display:block}.intro{grid-template-columns:1fr}.req summary{grid-template-columns:3em minmax(0,1fr) 62px 60px}.req-type{display:none}.req svg{grid-column:1/-1;order:9}.req-facts{grid-template-columns:1fr 1fr;padding-left:0}}
@media(max-width:620px){.intro,.split,.files{padding:16px}.advice{padding:4px 16px}.split,.file-tools{grid-template-columns:1fr}.no-shot .tiles{grid-template-columns:1fr 1fr}.point ul{padding-left:18px}.point-head,.point summary{grid-template-columns:auto 2em 1fr}.point summary:after{grid-column:3}.expiry{grid-template-columns:1fr;padding:16px}.days{justify-self:start}.facts,.details,.protocols{grid-template-columns:1fr}.report-top,.report h3,.details,.chain,.protocols{padding-inline:16px}.checks{padding:0 16px 16px}.chain-end{padding-inline:16px}.chain li{grid-template-columns:1fr}.shell{width:calc(100% - 26px)}main{padding-top:36px}.tabs{padding:0 8px}.tabs button{padding:12px 9px 9px;font-size:.86rem}form{padding:16px}.form-line{grid-template-columns:1fr}.submit{justify-self:start}}
.dns-records{display:grid;gap:8px;white-space:normal}.dns-record{display:grid;grid-template-columns:12ch minmax(0,1fr);gap:10px;align-items:start}.dns-record+.dns-record{padding-top:8px;border-top:1px solid var(--line)}.dns-ttl{display:block;width:12ch;white-space:nowrap;font-family:ui-monospace,Consolas,monospace;font-variant-numeric:tabular-nums;color:var(--muted)}.dns-data{min-width:0}.dns-owner,.dns-value{display:block;overflow-wrap:anywhere;white-space:pre-wrap}.dns-owner{color:var(--muted);font-size:.77rem}.dns-value{font-family:ui-monospace,Consolas,monospace}.dns-spf{margin-top:5px;font-size:.81rem}.dns-spf ul{margin:3px 0 0;padding-left:17px}
.share-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px;margin:12px 0}.share-row button{border:1px solid var(--blue);border-radius:8px;background:var(--sheet);color:var(--blue);padding:7px 12px;font:inherit;font-weight:650;cursor:pointer}.share-row button:disabled{opacity:.6;cursor:wait}.share-row input{width:min(100%,36rem);padding:7px 9px;font-size:.85rem}.share-row p{margin:0}.share-row .hint{font-size:.84rem}.measured{font-size:.84rem;color:var(--muted);margin:7px 0 0}
.top-links{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:4px 16px}
/* The visual layer: colours and shapes over the plain styles above */
.ip-map{margin-top:18px;border:1px solid var(--line);border-radius:14px;overflow:hidden;background:var(--light)}.ip-map>div{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 16px;background:#eaf0f8}.ip-map h3{margin:0;font-size:1rem}.ip-map a{font-size:.84rem;font-weight:650}.ip-map iframe{display:block;width:50%;height:330px;margin-left:auto;border:0}.ip-map p{margin:0;padding:9px 16px;color:var(--muted);font-size:.84rem;text-align:right}@media(max-width:820px){.ip-map iframe{width:100%}.ip-map p{text-align:left}}
body{background:radial-gradient(circle at 8% 8%,#d6f1ea 0 12%,transparent 30%),radial-gradient(circle at 94% 18%,#e4dcff 0 8%,transparent 28%),var(--paper)}
header{background:rgba(255,255,255,.82);backdrop-filter:blur(16px);border-bottom-color:#c9dce0}.top{min-height:82px}.brand{min-width:0;font-size:1.25rem}.brand span{overflow-wrap:anywhere}.brand img{width:174px;max-height:56px;object-fit:contain;object-position:left center;display:block}.brand img.mini{width:auto;max-width:150px;max-height:44px}@media(max-width:620px){.top{flex-wrap:wrap;min-height:0;padding:12px 0}.brand{flex:1 1 210px;font-size:1.05rem;gap:10px}.brand img.mini{max-width:120px;max-height:34px}.top-links{flex-wrap:nowrap;margin-left:-10px}}.source{padding:7px 10px;border-radius:999px;background:#eef5ff}.source:hover{background:#dff4ef}.surface{border-radius:22px;border-color:#c9dce0;box-shadow:0 18px 50px #10243f18}.tabs{background:linear-gradient(90deg,#eef8f7,#f5f0ff)}.tabs button[aria-pressed=true]{color:var(--teal);border-bottom-color:var(--teal)}.submit{background:linear-gradient(135deg,#1749a8,#16867f);border:0;box-shadow:0 8px 18px #16867f35}
</style>
</head>
<body>
<header><div class="shell top"><div class="brand"><?php if ($brand['logo']!==''): ?><img<?= $brand['both']?' class="mini"':'' ?> src="<?= htmlspecialchars($brand['logo'],ENT_QUOTES) ?>" alt="<?= $brand['both']?'':htmlspecialchars($brand['name'],ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8') ?>"><?php endif; if ($brand['both']): ?><span><?= htmlspecialchars($brand['name'],ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8') ?></span><?php endif; ?></div><div class="top-links"><a class="source" href="<?= $language === 'en' ? '?lang=nl' : '?lang=en' ?>" lang="<?= $language === 'en' ? 'nl' : 'en' ?>"><?= $language === 'en' ? 'Nederlands' : 'English' ?></a><a class="source" href="https://github.com/dzaal/diagnose-tools"><?= $label('Broncode op GitHub') ?></a></div></div></header>
<main class="shell">
<h1><?= $label('Diagnosetools') ?></h1>
<p class="lead"><?= $label('Onderzoek DNS, domeinregistratie, certificaten, e-mail of de laadtijd van een webpagina.') ?></p>
<div class="surface">
<nav class="tabs" aria-label="<?= $label('Diagnosetools') ?>">
<button type="button" data-type="dns" aria-pressed="true">DNS</button>
<button type="button" data-type="whois" aria-pressed="false">WHOIS</button>
<button type="button" data-type="tls" aria-pressed="false">SSL/TLS</button>
<button type="button" data-type="dmarc" aria-pressed="false">DMARC</button>
<button type="button" data-type="smtp" aria-pressed="false">SMTP</button>
<button type="button" data-type="page" aria-pressed="false"><?= $label('Paginatest') ?></button>
<button type="button" data-type="ip" aria-pressed="false">IP Lookup</button>
</nav>
<form id="check">
<label for="target" id="label"><?= $label('Domeinnaam') ?></label>
<div class="form-line"><input id="target" name="target" required placeholder="example.com" inputmode="url" autocomplete="off" spellcheck="false" maxlength="1400" aria-describedby="hint"><button class="submit" id="submit" type="submit"><?= $label('Start DNS-analyse') ?></button></div>
<p class="hint" id="hint"><?= $label('Bekijk publieke DNS-records, TTL en DNSSEC, per resolver: Cloudflare of Google.') ?></p>
</form>
</div>
<p id="status" role="status" aria-live="polite"></p>
<section id="result" aria-labelledby="report-title" hidden></section>
</main>
<script nonce="<?= $nonce ?>">
'use strict';
// The state from PHP (see $pageState above) and the translation of a text
const pageState=<?= json_encode($pageState,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_INVALID_UTF8_SUBSTITUTE) ?>;
const t=key=>pageState.strings[key]??key;
const locale=pageState.language==='nl'?'nl-NL':'en-GB';
// Per tool: the text of the button and the explanation under the field
const tools={
 ip:[t("Zoek IP-adres"),t("Bekijk publieke netwerkgegevens, ASN, locatie en reverse DNS.")],
 whois:[t("Zoek registratiegegevens"),t("Vul het geregistreerde domein in voor registrar, status, registratiedatums, nameservers en DNSSEC.")],
 dns:[t("Start DNS-analyse"),t("Bekijk publieke DNS-records, TTL en DNSSEC, per resolver: Cloudflare of Google.")],
 tls:[t("Start SSL-analyse"),t("Bekijk de TLS-verbinding, geldigheid, hostnamen en certificaatketen.")],
 dmarc:[t("Controleer DMARC"),t("Controleer de publicatie, syntaxis, het beleid en toestemming voor externe rapportage.")],
 smtp:[t("Test SMTP"),t("Meet de verbinding met de MX-servers en controleer reverse DNS, de banner en STARTTLS.")],
 page:[t("Meet de pagina"),'Laad de pagina in een browser: schermafbeelding, laadtijd, verbeterpunten en een waterval per request.']
};
const byId=id=>document.getElementById(id);
const result=byId('result'),status=byId('status'),target=byId('target'),submit=byId('submit');
// tool: the chosen one. active: the running request. group: the tab chosen in the last report, kept for the next
const tabs=[...document.querySelectorAll('[data-type]')];
let tool='dns',active=null,group=0;
// A new element with text and a class. Text is always text: nothing from a measurement can become HTML
function element(tag,text,cls){
 const node=document.createElement(tag);
 if(text!==undefined)node.textContent=String(text);
 if(cls)node.className=cls;
 return node;
}
// The page test needs a URL, the other tools a name: https:// is added or taken off
function tidyTarget(){
 const value=target.value.trim();if(!value)return;
 if(tool==='page'){if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(value))target.value='https://'+value.replace(/^\/+/,'');return;}
 if(value.includes('://')){try{target.value=new URL(value).hostname;}catch{}}
}
target.addEventListener('change',tidyTarget);
// Keeps tool and name in the address (#dns/example.com), so the page can be bookmarked and reloaded
function updateToolSlug(){const value=target.value.trim();history.replaceState(null,'','#'+tool+(value?'/'+encodeURIComponent(value):''));}
// Chooses a tool: stops a running measurement and changes the field, the button and the explanation
function select(name,focus){
 if(active)active.abort();
 active=null;tool=name;submit.disabled=false;status.textContent='';status.className='';result.hidden=true;
 tabs.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.type===name)));
 const isPage=name==='page';
 byId('label').textContent=isPage?t("Pagina-URL"):name==='ip'?t("IP-adres"):t("Domeinnaam");
 target.placeholder=isPage?'https://example.com/':name==='ip'?'8.8.8.8':'example.com';
 if(name==='ip' && pageState.visitorIp)target.value=pageState.visitorIp;
 tidyTarget();
 submit.textContent=tools[name][0];byId('hint').textContent=tools[name][1];
 updateToolSlug();
 if(focus)target.focus();
}
for(const button of tabs)button.addEventListener('click',()=>select(button.dataset.type,true));
// The other way round: the choice out of #dns/example.com
function restoreToolSlug(){const raw=location.hash.replace(/^#/,'');if(!raw)return;const slash=raw.indexOf('/'),name=decodeURIComponent(slash<0?raw:raw.slice(0,slash));if(!tabs.some(b=>b.dataset.type===name))return;select(name,false);if(slash>=0){target.value=decodeURIComponent(raw.slice(slash+1));tidyTarget();}}
restoreToolSlug();

// The records of one type, with the result of the SPF check under an SPF record
function dnsRecordList(records){
 const list=element('div',undefined,'dns-records');
 for(const record of records){
  const row=element('div',undefined,'dns-record'),data=element('div',undefined,'dns-data');
  const ttl=element('span',record.ttl+' s','dns-ttl');ttl.setAttribute('aria-label','TTL '+record.ttl+t(" seconden"));
  data.append(element('span',record.name,'dns-owner'),element('span',record.value,'dns-value'));
  if(record.spf){
   const {errors,warnings}=record.spf,notice=element('div',undefined,'dns-spf');
   notice.append(element('strong',errors.length?t("SPF: syntaxisfout"):warnings.length?t("SPF: controlepunten"):t("SPF: syntaxis geldig"),errors.length?'fail':warnings.length?'warn':'pass'));
   if(errors.length||warnings.length){
    const details=element('ul');
    errors.forEach(message=>details.append(element('li',message,'fail')));
    warnings.forEach(message=>details.append(element('li',message,'warn')));
    notice.append(details);
   }
   data.append(notice);
  }
  row.append(ttl,data);list.append(row);
 }
 return list;
}
// A table with a coloured Pass / Warning / Fail; a cell with a list becomes a list of DNS records
function resultTable(columns,rows){
 const table=element('table'),wrap=element('div',undefined,'table-wrap');
 wrap.tabIndex=0;wrap.setAttribute('aria-label',t("Meetresultaten"));
 const head=table.createTHead().insertRow();
 columns.forEach(column=>{const th=element('th',column);th.scope='col';head.append(th);});
 const body=table.createTBody();
 rows.forEach(row=>{const tr=body.insertRow();row.forEach((value,i)=>{
   const td=tr.insertCell();
   if(Array.isArray(value)){td.append(dnsRecordList(value));return;}
   td.textContent=value;
   const cls=['Pass','OK'].includes(value)?'pass':value==='Fail'?'fail':value===t("Waarschuwing")?'warn':'';
   if(i<3&&cls)td.className=cls;
 });});
 wrap.append(table);return wrap;
}
// One tab per group: a DNS resolver, or an address with a certificate of its own. draw(group) makes the content
function groupTabs(name,groups,draw,start,chosen){
 const bar=element('div',undefined,'subtabs'),panel=element('div'),all=[];
 bar.setAttribute('role','tablist');bar.setAttribute('aria-label',name);
 panel.id='group-panel';panel.setAttribute('role','tabpanel');
 const show=(n,focus)=>{
  if(chosen)chosen(n);
  all.forEach((b,i)=>{b.setAttribute('aria-selected',String(i===n));b.tabIndex=i===n?0:-1;});
  panel.setAttribute('aria-labelledby',all[n].id);panel.replaceChildren(draw(groups[n]));
  if(focus)all[n].focus();
 };
 groups.forEach((g,i)=>{
  const b=element('button',g.label);b.type='button';b.id='group-'+i;b.setAttribute('role','tab');b.setAttribute('aria-controls',panel.id);
  b.addEventListener('click',()=>show(i));
  b.addEventListener('keydown',e=>{
   const n={ArrowRight:(i+1)%all.length,ArrowLeft:(i+all.length-1)%all.length,Home:0,End:all.length-1}[e.key];
   if(n!==undefined){e.preventDefault();show(n,true);}
  });
  all.push(b);bar.append(b);
 });
 show(Math.min(start,groups.length-1));
 return [bar,panel];
}
// Dates and times in UTC: the same for everybody who opens a shared report
const day=t=>new Intl.DateTimeFormat(locale,{timeZone:'UTC',day:'numeric',month:'short',year:'numeric'}).format(t*1000);
const clock=t=>new Intl.DateTimeFormat(locale,{timeZone:'UTC',hour:'2-digit',minute:'2-digit'}).format(t*1000)+' UTC';
const badge=state=>{const b=element('span',{pass:'✓',warn:'!',fail:'✕'}[state]||'–','badge '+state);b.setAttribute('aria-hidden','true');return b;};
// A list of names and values: [name, value, {wide, code, sub}]
function facts(cls,list){
 const dl=element('dl',undefined,cls);
 list.forEach(([label,value,opt={}])=>{
  const cell=element('div',undefined,opt.wide?'wide':''),dd=element('dd',value instanceof Node?undefined:value,opt.code?'code':'');
  if(value instanceof Node)dd.append(value);
  if(opt.sub)dd.append(element('small',opt.sub));
  cell.append(element('dt',label),dd);dl.append(cell);
 });
 return dl;
}
// Copy and download buttons of one certificate
function pemButtons(cert){
 const box=element('div',undefined,'acts'),copy=element('button',t("Kopieer")),save=element('button','Download');
 copy.type=save.type='button';copy.setAttribute('aria-label',t("Kopieer certificaat ")+cert.name);save.setAttribute('aria-label',t("Download certificaat ")+cert.name);
 copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(cert.pem);copy.textContent=t("Gekopieerd");}catch{copy.textContent=t("Mislukt");}setTimeout(()=>copy.textContent=t("Kopieer"),1800);});
 save.addEventListener('click',()=>{const a=element('a');a.href=URL.createObjectURL(new Blob([cert.pem],{type:'application/x-pem-file'}));a.download=cert.name.replace(/^\*/,'wildcard').replace(/[^a-z0-9.-]+/gi,'-')+'.pem';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);});
 box.append(copy,save);return box;
}
// The report of one certificate: validity, checks, names, security, chain and TLS versions
function certificateReport(data,c){
 const box=element('div',undefined,'surface report'),top=element('div',undefined,'report-top'),verdict=element('p',data.target+t(":443 · certificaat is "),'verdict');
 verdict.append(element('span',c.trusted?t("vertrouwd"):t("niet vertrouwd"),c.trusted?'pass':'fail'));
 top.append(verdict,element('p','IP: '+c.ips.join(t(" en "))+t(" · testtijd ")+data.seconds.toLocaleString(locale)+' s','meta'));
 const life=Math.max(1,c.to-c.from),total=Math.round(life/86400),expired=c.days<0;
 const row=element('div',undefined,'expiry'),days=element('div',undefined,'days'+(expired?' fail':c.days<14?' warn':'')),right=element('div');
 days.append(element('b',Math.abs(c.days)),element('span',expired?t("dagen verlopen"):c.days===1?t("dag over"):t("dagen over")));
 const until=element('p',(expired?t("Verlopen op "):t("Verloopt op "))+day(c.to)+' ','until');until.append(element('small',t("om ")+clock(c.to)));
 const bar=element('div',undefined,'life'),zone=element('u'),done=element('i');bar.setAttribute('aria-hidden','true');
 zone.style.width='33.4%';done.style.width=Math.min(100,Math.max(1,(c.now-c.from)/life*100))+'%';bar.append(zone,done);
 right.append(until,bar,element('p',t("Gestreept: gebruikelijke periode om te verlengen"),'life-key'),
  facts('facts',[[t("Uitgegeven"),day(c.from)],[t("Looptijd"),total+t(" dagen")],[t("Vandaag"),expired?t("Verlopen"):t("Dag ")+Math.max(0,Math.floor((c.now-c.from)/86400)+1)+t(" van ")+total]]));
 row.append(days,right);
 const checks=element('ul',undefined,'checks');(Array.isArray(c.checks)?c.checks:[]).forEach(([state,text])=>{const li=element('li');li.append(badge(state),element('span',text));checks.append(li);});
 const names=element('ul',undefined,'names');(Array.isArray(c.names)?c.names:[]).forEach(n=>names.append(element('li',n)));
 const caa=data.caa&&Array.isArray(data.caa.records)?(data.caa.records===null?t("Niet gemeten"):data.caa.records.length?data.caa.records.join('\n'):t("Geen CAA-record")):t("Niet gemeten");
 const chain=element('ol',undefined,'chain');
  (Array.isArray(c.chain)?c.chain:[]).forEach(x=>{
  const li=element('li',undefined,x.role===t("Rootcertificaat")?'root':''),text=element('div');
  text.append(element('p',x.role,'role'),element('p',x.name+(x.org&&x.org!==x.name?' · '+x.org:'')),element('p',t("Ondertekend door ")+(x.issuer||'—'),'sub'),element('p',t("Geldig ")+day(x.from)+' – '+day(x.to),'sub'));
  li.append(text,pemButtons(x));chain.append(li);
 });
 const pq=/ML-KEM|MLKEM|Kyber|X25519MLKEM|post.?quantum|hybrid/i.test(String(c.connection||''))?t('Onderhandeld'):t('Niet onderhandeld');
 box.append(top,row,checks,element('h3',t("Certificaatgegevens")),facts('details',[
  [t("Naam (CN)"),c.name],[t("Uitgever"),c.issuer],['Type',c.kind,{wide:true}],
  [t("Certificaatnamen (")+c.names.length+')',c.names.length?names:'—',{wide:true}],
  [t("Serienummer"),c.serial,{code:true}],[t("SHA-256-vingerafdruk"),c.sha256,{code:true}]]),
  element('h3',t("Beveiliging")),facts('details',[
  [t("Sleutel en handtekening"),c.key],[t("Verbinding"),c.connection],[t("Post-quantum key exchange"),pq,{sub:t('Gebaseerd op de werkelijk onderhandelde TLS-verbinding.')}],
  ['Certificate Transparency',c.scts===1?t("1 SCT in het certificaat"):c.scts+t(" SCT’s in het certificaat")],
  ['DNS CAA',caa,{sub:data.caa.records===null?'':data.caa.records.length?t("Van ")+data.caa.name:t("Elke certificaatautoriteit mag een certificaat uitgeven")}]]),
  element('h3',t("Certificaatketen")),chain);
 if(c.root)box.append(element('p',t("De keten eindigt bij ")+c.root+t(". Die stuurt de server niet mee, omdat browsers hem zelf hebben."),'chain-end'));
 if(Array.isArray(data.protocols)&&data.protocols.length){
  const list=element('ul',undefined,'protocols');
  data.protocols.forEach(p=>{const li=element('li',undefined,p.state==='fail'?'fail':''),t=element('div');t.append(element('b',p.name),element('span',p.text));li.append(badge(p.state),t);list.append(li);});
  box.append(element('h3',t("Protocollen")),list);
 }
 return box;
}
// SSL/TLS: one report, or a tab for each address that has a certificate of its own
function tlsReport(data){
 const out=(Array.isArray(data.failed)?data.failed:[]).map(f=>element('p',f.ip+': '+f.error,'unreached'));
 if(data.certs.length===1)out.push(certificateReport(data,data.certs[0]));
 if(data.certs.length>1)out.push(...groupTabs(t("IP-adres"),data.certs.map(c=>({...c,label:c.ips.join(t(" en "))})),c=>certificateReport(data,c),0));
 return out;
}
const size=b=>b>=1e6?(b/1e6).toLocaleString(locale,{maximumFractionDigits:1})+' MB':b>=1000?Math.round(b/1000).toLocaleString(locale)+' kB':b+' B';
const time=ms=>ms===null||ms===undefined?'—':ms>=1000?(ms/1000).toLocaleString(locale,{maximumFractionDigits:2})+' s':ms+' ms';
const host=url=>{try{return new URL(url).hostname;}catch{return url;}};
// A request that is the website's fault: not what this tool skipped or the page itself stopped
const failed=r=>r.status>=400||(!r.status&&r.error&&r.error!=='niet opgehaald'&&!r.error.startsWith('afgebroken'));
// The parts of a request in the waterfall: [field, name, colour]
const phases=[['blocked','Wachtrij','#8c9aae'],['connect','DNS en verbinden','#2877af'],['ssl','TLS','#8558b5'],['wait',t("Wachten op antwoord"),'#c98a12'],['receive','Download','#078371']];
const ns='http://www.w3.org/2000/svg';
// A grade (A to F) in its colour
function gradeBadge(grade){return element('span',grade,'grade '+(grade<'C'?'good':grade<'E'?'fair':'poor'));}
// One table: how the size or the number of requests is divided over the types or the domains
function shares(title,groups,total,show){
 const box=element('div'),table=element('table',undefined,'shares');box.append(element('h4',title),table);
 Object.entries(groups).filter(([,v])=>v>0).sort((a,b)=>b[1]-a[1]).forEach(([name,v],i,all)=>{
  if(i>7)return;
  const rest=i===7&&all.length>8?all.slice(7).reduce((n,x)=>n+x[1],0):0,n=rest||v,part=n/total*100,tr=table.insertRow(),bar=element('i');
  const label=element('th',rest?'Overige':name);label.scope='row';
  bar.style.width=part+'%';const cell=tr.insertCell();tr.prepend(label);cell.className='share';cell.append(bar);
  tr.insertCell().textContent=part.toLocaleString(locale,{maximumFractionDigits:1})+'%';tr.insertCell().textContent=show(n);
 });
 return box;
}
// One request in the waterfall of a page test; its details are made when it is opened
function requestRow(r,max,load){
 const row=element('details',undefined,'req'),head=element('summary'),name=element('span',undefined,'req-name');
 const path=(()=>{try{const u=new URL(r.url);return (u.pathname.split('/').filter(Boolean).pop()||u.hostname)+(u.pathname==='/'?'':u.search);}catch{return r.url;}})();
 name.append(element('b',path),element('small',host(r.url)));name.title=r.url;
 const svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 1000 14');svg.setAttribute('preserveAspectRatio','none');svg.setAttribute('aria-hidden','true');
 let at=r.start;
 phases.forEach(([key,,color])=>{if(!r[key])return;const rect=document.createElementNS(ns,'rect');rect.setAttribute('x',at/max*1000);rect.setAttribute('width',Math.max(1.5,r[key]/max*1000));rect.setAttribute('height',14);rect.setAttribute('fill',color);svg.append(rect);at+=r[key];});
 if(load){const line=document.createElementNS(ns,'rect');line.setAttribute('x',load/max*1000);line.setAttribute('width',2);line.setAttribute('height',14);line.setAttribute('fill','#a0222c');svg.append(line);}
 const state=element('span',r.status||'—','code '+(failed(r)?'poor':r.status>=300?'fair':r.status?'good':''));
 head.append(state,name,element('span',r.type,'req-type'),element('span',size(r.bytes),'req-size'),svg,element('span',time(r.total),'req-time'));
 row.append(head);
 row.addEventListener('toggle',()=>{
  if(!row.open||row.children.length>1)return;
  const list=[['Adres',r.url,{wide:true}],[t("Antwoord"),(r.status||'geen')+(r.error?' · '+r.error:'')],['Soort',r.mime||r.type],['Protocol',r.protocol||'—'],['Compressie',r.encoding||'geen'],['Cache-Control',r.cache||'—'],['Begint na',time(r.start)]];
  phases.forEach(([key,label])=>list.push([label,time(r[key])]));
  row.append(facts('req-facts',list));
 });
 return row;
}
// The waterfall with sorting and a filter; the first 25 requests until all are asked for
function fileRequests(list,load){
 const box=element('div',undefined,'files'),tools=element('div',undefined,'file-tools'),order=element('select'),filter=element('input'),rows=element('div'),more=element('button','','more');
 const max=Math.max(1,load||0,...list.map(r=>r.start+(r.total||0)));let all=false;
 order.id='order';filter.id='filter';filter.type='search';filter.placeholder='bijv. .js of googletagmanager';more.type='button';
 const sorts={'Laadvolgorde':()=>0,'Grootste eerst':(a,b)=>b.bytes-a.bytes,'Traagste eerst':(a,b)=>(b.total||0)-(a.total||0),'Langst gewacht':(a,b)=>b.wait-a.wait,'Fouten eerst':(a,b)=>failed(b)-failed(a),'Domein':(a,b)=>host(a.url).localeCompare(host(b.url)),'Soort':(a,b)=>a.type.localeCompare(b.type)};
 Object.keys(sorts).forEach(name=>order.append(element('option',name)));
 [['Sorteren',order],['Filter op adres',filter]].forEach(([text,field])=>{const label=element('label',text);label.htmlFor=field.id;const cell=element('div');cell.append(label,field);tools.append(cell);});
 const legend=element('div',undefined,'legend');
 phases.forEach(([,label,color])=>{const item=element('span',label),dot=element('i');dot.style.background=color;item.prepend(dot);legend.append(item);});
 if(load){const item=element('span','Pagina geladen'),line=element('i',undefined,'line');item.prepend(line);legend.append(item);}
 const axis=element('div',undefined,'axis'),scale=element('div');[0,.25,.5,.75,1].forEach(n=>scale.append(element('span',time(Math.round(max*n)))));axis.setAttribute('aria-hidden','true');axis.append(scale);
 const draw=()=>{
  const found=list.filter(r=>r.url.toLowerCase().includes(filter.value.trim().toLowerCase())).sort(sorts[order.value]);
  rows.replaceChildren(...found.slice(0,all?undefined:25).map(r=>requestRow(r,max,load)));
  if(!found.length)rows.append(element('p','Geen request met deze tekst in het adres.','hint'));
  more.hidden=all||found.length<=25;more.textContent='Toon alle '+found.length+' requests';
 };
 order.addEventListener('change',draw);filter.addEventListener('input',draw);more.addEventListener('click',()=>{all=true;draw();});
 box.append(tools,legend,axis,rows,more);draw();return box;
}
// The report of a page test: picture, numbers, advice, division and waterfall
function pageReport(data){
 const box=element('div',undefined,'surface report'),top=element('div',undefined,'report-top'),verdict=element('p',undefined,'verdict');
 verdict.append(data.load===null?'De pagina was niet op tijd klaar':'Geladen in '+time(data.load));
 top.append(verdict,element('p',data.final+' · antwoord '+(data.status||'—'),'meta'));box.append(top);
 const intro=element('div',undefined,'intro'+(data.shot?'':' no-shot')),count=data.requests.length;
 if(data.shot){
  const src='data:image/webp;base64,'+data.shot,open=element('button',undefined,'shot'),small=element('img'),dialog=element('dialog',undefined,'large'),large=element('img'),close=element('button','Sluiten');
  small.src=large.src=src;small.alt=large.alt='Schermafbeelding van '+host(data.final);small.width=large.width=1280;small.height=large.height=800;
  open.type=close.type='button';open.setAttribute('aria-label','Vergroot de schermafbeelding');open.append(small);open.addEventListener('click',()=>dialog.showModal());
  close.addEventListener('click',()=>dialog.close());dialog.addEventListener('click',e=>{if(e.target===dialog)dialog.close();});dialog.append(large,close);intro.append(open,dialog);
 }
 const score=element('span');score.append(gradeBadge(data.grade),' '+data.score);
 intro.append(facts('tiles',[['Cijfer',score],['Laadtijd',time(data.load)],['Paginagrootte',size(data.bytes)],['Requests',String(count)],['Serverreactie',time(data.reaction)],['Eerste beeld',time(data.paint)]]));
 box.append(intro,element('h3','Verbeterpunten'));
 const advice=element('div',undefined,'advice');
 data.advice.forEach(a=>{
  const has=a.files.length>0,row=element(has?'details':'div',undefined,'point'),head=element(has?'summary':'div',undefined,'point-head'),text=element('div');
  text.append(element('b',a.name),element('p',a.text));head.append(gradeBadge(a.grade),element('span',String(a.score),'points'),text);row.append(head);
  if(has){const files=element('ul');a.files.forEach(f=>files.append(element('li',f)));if(a.more)files.append(element('li','en nog '+a.more));row.append(files);}
  advice.append(row);
 });
 const sum=(key,value)=>data.requests.reduce((o,r)=>{const k=key(r);o[k]=(o[k]||0)+value(r);return o;},{}),one=()=>1,bytes=r=>r.bytes,type=r=>failed(r)?'Fout':r.type,number=n=>n.toLocaleString(locale);
 const split=element('div',undefined,'split');
 split.append(shares('Grootte per soort',sum(type,bytes),data.bytes||1,size),shares('Requests per soort',sum(type,one),count,number),
  shares('Grootte per domein',sum(r=>host(r.url),bytes),data.bytes||1,size),shares('Requests per domein',sum(r=>host(r.url),one),count,number),shares('Antwoordcodes',sum(r=>r.status?String(r.status):t("Geen antwoord"),one),count,number));
 box.append(advice,element('h3','Verdeling'),split,element('h3','Requests'),fileRequests(data.requests,data.load));
 return box;
}
// The button that makes the link to this report and copies it
function shareControls(data){
 const row=element('div',undefined,'share-row');
 const button=element('button',data.shared?t("Kopieer deellink"):t("Deel rapport"));button.type='button';
 const link=element('input');link.type='url';link.readOnly=true;link.hidden=true;link.setAttribute('aria-label',t("Deellink"));
 const note=element('p',data.shared?t("Opgeslagen meting"):t("De link opent deze meting en blijft zeven dagen geldig."),'hint');note.setAttribute('aria-live','polite');
 let url=data.shared?location.origin+location.pathname:'';
 button.addEventListener('click',async()=>{
  button.disabled=true;
  try{
   if(!url){
    const response=await fetch(pageState.endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'share',draft:data.draft})});
    const share=await response.json();
    if(!response.ok||!share.ok)throw new Error(share.error||t("De deellink kon niet worden gemaakt."));
    url=new URL(share.path,location.origin).href;
   }
   link.value=url;link.hidden=false;button.textContent=t("Kopieer deellink");
   try{await navigator.clipboard.writeText(url);note.textContent=t("Deellink gekopieerd.");}
   catch{link.focus();link.select();note.textContent=t("Kopieer de geselecteerde deellink.");}
  }catch(error){note.textContent=error.message;}finally{button.disabled=false;}
 });
 row.append(button,link,note);return row;
}
// Draws a result: data has requests (page test), certs (SSL/TLS), groups (DNS) or rows (the others)
function render(data){
 const outer=element('div',undefined,'result-head'),title=element('h2',data.title);title.id='report-title';
 outer.append(title,element('span',data.target,'target'));result.replaceChildren(outer);
 if(data.measured){
  const date=new Intl.DateTimeFormat(locale,{dateStyle:'medium',timeStyle:'short'}).format(data.measured*1000);
  result.append(element('p',t("Gemeten op ")+date,'measured'));
 }
 if(data.draft||data.shared)result.append(shareControls(data));
 else if('draft' in data)result.append(element('p',t("Delen is tijdelijk niet beschikbaar voor deze meting."),'hint'));
 if(data.requests)result.append(pageReport(data));
 else if(data.certs)result.append(...tlsReport(data));
 else if(data.groups)result.append(...groupTabs('Resolver',data.groups,g=>resultTable(data.columns,g.rows),group,n=>{group=n;}));
 else result.append(resultTable(data.columns,data.rows));
 if(data.title==='IP Lookup' && Array.isArray(data.rows)){
  const coordinate=data.rows.find(row=>Array.isArray(row)&&['Coördinaten','Coordinates','Coordonnées','Koordinaten','Coordenadas','Coordinate','Coordinates (IPinfo)'].includes(String(row[0]))&&typeof row[1]==='string')?.[1]||'';
  const match=coordinate.match(/^\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*$/);
  if(match){const lat=Number(match[1]),lon=Number(match[2]),d=.08;const map=element('section',undefined,'ip-map'),head=element('div');head.append(element('h3',t('Geschatte locatie')));const open=element('a',t('Open grotere kaart'));open.href='https://www.openstreetmap.org/?mlat='+encodeURIComponent(lat)+'&mlon='+encodeURIComponent(lon)+'#map=11/'+encodeURIComponent(lat)+'/'+encodeURIComponent(lon);open.target='_blank';open.rel='noopener noreferrer';head.append(open);map.append(head);const frame=document.createElement('iframe');frame.title=t('Kaart van de geschatte IP-locatie');frame.loading='eager';frame.src='https://www.openstreetmap.org/export/embed.html?bbox='+encodeURIComponent((lon-d)+','+(lat-d)+','+(lon+d)+','+(lat+d))+'&layer=mapnik&lang=en&marker='+encodeURIComponent(lat+','+lon);console.log('[Microscience IP Lookup] OpenStreetMap embed', {lat, lon, src:frame.src});frame.addEventListener('load',()=>console.log('[Microscience IP Lookup] OpenStreetMap embed loaded'));frame.addEventListener('error',()=>console.log('[Microscience IP Lookup] OpenStreetMap embed failed'));map.append(frame,element('p',t('Locatie is benaderend en gebaseerd op het IP-netwerk. Kaart: OpenStreetMap.')));result.append(map);}else console.log('[Microscience IP Lookup] No usable coordinates in IP response', {rows:data.rows});
 }
 if(data.links){
  const sources=element('div',undefined,'share-row');
  for(const entry of data.links){
   const url=new URL(entry.href);if(url.protocol!=='https:')continue;
   const a=element('a',entry.label);a.href=url.href;a.target='_blank';a.rel='noopener noreferrer';sources.append(a);
  }
  result.append(sources);
 }
 if(data.note)result.append(element('p',data.note,'hint'));
 result.hidden=false;
}
// The form: one measurement at a time; a new one cancels the one that is still running
byId('check').addEventListener('submit',async e=>{
 e.preventDefault();tidyTarget();updateToolSlug();
 if(active)active.abort();
 const task=new AbortController();active=task;submit.disabled=true;
 status.className='';status.textContent=tool==='page'?'De pagina wordt geladen in een browser. Dit duurt meestal 3 tot 20 seconden…':t("Meting loopt…");result.hidden=true;
 try{
  const response=await fetch(pageState.endpoint,{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({tool,target:target.value.trim()}),signal:task.signal});
  const data=await response.json();
  if(!response.ok||!data.ok)throw new Error(data.error||t("De meting is mislukt."));
  if(active!==task)return;
  render(data);status.textContent=t("Meting afgerond.");
 }catch(error){
  if(active!==task)return;
  status.className='error';status.textContent=error instanceof SyntaxError?t("De meting gaf geen leesbaar antwoord."):error.message;
 }finally{if(active===task){active=null;submit.disabled=false;}}
});
// Opened at the address of a name or a shared report
if(pageState.route){
 target.value=pageState.report?.target||pageState.route.host;
 select(pageState.route.tool,false);
 if(pageState.report)render(pageState.report);
}
if(pageState.error){status.className='error';status.textContent=pageState.error;}
</script>
</body>
</html>
