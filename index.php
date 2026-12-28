<?php
declare(strict_types=1);

require __DIR__.'/Diagnostics.php';
require __DIR__.'/Reports.php';
require __DIR__.'/Language.php';

$language=Language::choose($_GET,$_COOKIE);
header('Content-Language: '.$language);
$label=static fn(string $text): string=>htmlspecialchars(Language::text($text,$language),ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex');

function allowedRequest(): bool
{
    $folder = sys_get_temp_dir().'/microscience-diagnose-'.substr(hash('sha256',__DIR__),0,16);
    if (!is_dir($folder) && !@mkdir($folder,0700) && !is_dir($folder)) return false;
    if (is_link($folder)) return false;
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
        if ($own>=12 || count($state)>=36) return false;
        $state[]=[$now,$id];
        rewind($fp);
        return ftruncate($fp,0) && fwrite($fp,json_encode($state))!==false;
    } finally { fclose($fp); }
}

if (($_SERVER['REQUEST_METHOD'] ?? '')==='POST') {
    header('Content-Type: application/json; charset=utf-8');
    try {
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
        $target=match($input['tool']) {
            'page'=>Diagnostics::url(trim($input['target'])),
            'ip'=>Diagnostics::ipAddress($input['target']),
            default=>Diagnostics::host($input['target'])
        };
        if(!allowedRequest()){ http_response_code(429); throw new RuntimeException('De tijdelijke limiet is bereikt. Probeer het over een minuut opnieuw.'); }
        $d=new Diagnostics();
        $result=match($input['tool']){
            'dns'=>$d->dns($target), 'whois'=>$d->whois($target), 'ip'=>$d->ipLookup($target), 'tls'=>$d->tls($target), 'dmarc'=>$d->dmarc($target), 'smtp'=>$d->smtp($target), 'page'=>$d->page($target)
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
$requestPath = parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$routedPath = is_string($_GET['report_route'] ?? null) ? $_GET['report_route'] : $requestPath;
$route = is_string($routedPath) ? Reports::route($routedPath) : null;
$scriptPath = (string)($_SERVER['SCRIPT_NAME'] ?? '');
$pageState = ['language'=>$language,'strings'=>$language==='en'?Language::EN:[],'endpoint'=>str_ends_with($scriptPath,'/index.php') ? $scriptPath : '/', 'route'=>$route, 'report'=>null];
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
$nonce=base64_encode(random_bytes(18));
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="<?= $language ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= $label('Diagnosetools') ?> · Microscience</title>
<style nonce="<?= $nonce ?>">
:root{color-scheme:light;--paper:#f5f7fb;--sheet:#fff;--ink:#122039;--muted:#52647c;--line:#d5dfec;--blue:#1749a8;--light:#e9f1ff;--green:#006646;--red:#a0222c;--orange:#875101}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:var(--blue)}.shell{width:min(1160px,100% - 48px);margin:auto}header{border-bottom:1px solid var(--line);background:var(--sheet)}.top{min-height:72px;display:flex;align-items:center;justify-content:space-between;gap:12px}.brand{display:flex;align-items:center;gap:12px;font-weight:720;letter-spacing:-.03em}.mark{width:26px;height:26px;border:2px solid var(--blue);border-radius:8px;display:grid;place-items:center}.mark:after{content:"";width:10px;height:10px;background:var(--blue);border-radius:4px;box-shadow:4px 4px 0 #c0d2f6}.source{font-size:.875rem;text-decoration:none}.source:hover{text-decoration:underline}main{padding:60px 0 64px}h1{font-size:clamp(2.5rem,5vw,4.6rem);line-height:1;letter-spacing:-.065em;margin:0 0 12px}h2{font-size:1.55rem;letter-spacing:-.035em;margin:0}.lead{color:var(--muted);max-width:60ch;margin:0 0 36px}.surface{background:var(--sheet);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 34px #142b5710;overflow:hidden}.tabs{display:flex;flex-wrap:wrap;gap:0;padding:0 22px;border-bottom:1px solid var(--line)}.tabs button{border:0;border-bottom:3px solid transparent;background:transparent;color:var(--muted);padding:16px 15px 13px;font:inherit;font-weight:650;cursor:pointer}.tabs button[aria-pressed=true]{border-bottom-color:var(--blue);color:var(--blue)}button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid var(--blue);outline-offset:3px}.subtabs{display:flex;flex-wrap:wrap;margin-top:14px;border-bottom:1px solid var(--line)}.subtabs button{border:0;border-bottom:3px solid transparent;background:transparent;color:var(--muted);padding:10px 15px 8px;font:inherit;font-weight:650;cursor:pointer}.subtabs button[aria-selected=true]{border-bottom-color:var(--blue);color:var(--blue)}form{padding:24px}.form-line{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:start}label{display:block;font-weight:650;margin-bottom:8px}input{width:100%;min-width:0;padding:13px 15px;border:1px solid #aebed4;border-radius:8px;background:#fcfdff;color:var(--ink);font:inherit}.submit{background:var(--blue);color:#fff;border:1px solid var(--blue);border-radius:8px;padding:13px 20px;font:inherit;font-weight:700;cursor:pointer}.submit:disabled{opacity:.62;cursor:wait}.hint{color:var(--muted);font-size:.91rem;margin:10px 0 0}#status{min-height:1.5em;margin:20px 0 0;color:var(--muted)}#status.error{color:var(--red)}#result{margin-top:24px}.result-head{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap}.target{font-size:.9rem;overflow-wrap:anywhere;color:var(--muted);font-family:ui-monospace,Consolas,monospace}.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--sheet);margin:14px 0}.table-wrap table{border-collapse:collapse;width:100%;font-size:.88rem}.table-wrap th{color:#314861;background:#eaf0f8}.table-wrap th,.table-wrap td{text-align:left;padding:10px 13px;border-bottom:1px solid var(--line);vertical-align:top}.table-wrap td{white-space:pre-wrap;overflow-wrap:anywhere;min-width:95px}.table-wrap td:last-child{min-width:200px}.report{margin:14px 0}.report-top{padding:18px 22px;background:#eaf0f8;border-bottom:1px solid var(--line)}.report-top p{margin:0}.report-top .verdict{font-size:1.2rem;font-weight:650;overflow-wrap:anywhere}.report-top .meta{color:var(--muted);font-size:.86rem;overflow-wrap:anywhere}
.expiry{display:grid;grid-template-columns:auto 1fr;gap:22px;padding:22px}.days{min-width:112px;padding:12px 14px;border:1px solid #bfe0d2;border-radius:10px;background:#e9f7f1;color:var(--green);text-align:center;align-self:start}.days b{display:block;font-size:2.7rem;line-height:1.05;letter-spacing:-.05em}.days span{font-size:.78rem;font-weight:650}.days.warn{border-color:#ecd3a4;background:#fff6e4;color:var(--orange)}.days.fail{border-color:#ecc3c6;background:#fdeff0;color:var(--red)}
.until{margin:0 0 12px;font-weight:650}.until small{font-weight:400;font-size:.86rem;color:var(--muted)}.life{position:relative;height:9px;border-radius:5px;background:var(--light);overflow:hidden}.life i{position:absolute;inset:0 auto 0 0;background:var(--blue)}.life u{position:absolute;inset:0 0 0 auto;background:repeating-linear-gradient(135deg,#f0c36a 0 5px,#fbe7bf 5px 10px)}.life-key{margin:5px 0 12px;text-align:right;font-size:.78rem;color:var(--muted)}
.facts{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:0}.facts div{border:1px solid var(--line);border-radius:8px;padding:8px 12px}.report dt{font-size:.8rem;color:var(--muted)}.report dd{margin:0;font-weight:650;overflow-wrap:anywhere;white-space:pre-line}.report dd.code{font-family:ui-monospace,Consolas,monospace;font-size:.84rem;font-weight:400}
.checks{list-style:none;margin:0;padding:0 22px 20px;display:grid;gap:8px}.checks li{display:flex;gap:10px;align-items:baseline}.badge{flex:none;display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;font-size:.8rem;font-weight:750;background:#e2f3ec;color:var(--green)}.badge.warn{background:#fdefd3;color:var(--orange)}.badge.fail{background:#fbe0e2;color:var(--red)}.badge.none{background:#e6ebf2;color:var(--muted)}
.report h3{margin:0;padding:11px 22px;background:#eaf0f8;border-block:1px solid var(--line);font-size:1rem}.details{display:grid;grid-template-columns:1fr 1fr;gap:16px 28px;margin:0;padding:18px 22px}.details .wide{grid-column:1/-1}.details dd small{display:block;font-weight:400;color:var(--muted);font-size:.84rem}
.chain{list-style:none;margin:0;padding:18px 22px;display:grid;gap:18px}.chain li{display:grid;grid-template-columns:1fr auto;gap:4px 16px;align-items:center;border-left:3px solid var(--blue);padding-left:14px}.chain li.root{border-color:var(--green)}.chain .role{font-size:.78rem;font-weight:700;color:var(--blue)}.chain .root .role{color:var(--green)}.chain p{margin:0;overflow-wrap:anywhere}.chain .sub{color:var(--muted);font-size:.86rem}.chain .acts{display:flex;gap:6px}.acts button{border:1px solid #aebed4;border-radius:7px;background:var(--sheet);color:var(--blue);padding:5px 11px;font:inherit;font-size:.84rem;font-weight:650;cursor:pointer}.chain-end{margin:0;padding:0 22px 18px;color:var(--muted);font-size:.86rem}
.protocols{list-style:none;margin:0;padding:18px 22px;display:grid;grid-template-columns:1fr 1fr;gap:12px}.protocols li{border:1px solid var(--line);border-radius:10px;padding:11px 14px;display:flex;gap:11px}.protocols li.fail{border-color:#ecc3c6;background:#fdf4f4;color:inherit;font-weight:400}.protocols b{display:block}.protocols span:last-child{font-size:.88rem;color:var(--muted)}.unreached{margin:14px 0 0;color:var(--red)}
.names{list-style:none;margin:0;padding:0;columns:13rem;column-gap:28px;white-space:normal}.names li{break-inside:avoid;padding:1px 0;font-weight:400}.table-wrap tr:last-child td{border-bottom:0}.pass{color:var(--green);font-weight:750}.fail{color:var(--red);font-weight:750}.warn{color:var(--orange);font-weight:750}.summary{display:flex;gap:14px 28px;flex-wrap:wrap;padding:16px 0 4px;margin:0}.summary div{min-width:100px}.summary dt{font-size:.82rem;color:var(--muted)}.summary dd{margin:0;font-size:1.4rem;font-weight:700}.water{margin:18px 0}.water h3{margin:0 0 10px}.timing-legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:.82rem}.timing-legend span:before{content:"";display:inline-block;width:10px;height:10px;margin-right:5px;border-radius:2px;background:currentColor}.timing-legend .dns-key{color:#8558b5}.timing-legend .conn-key{color:#2877af}.timing-legend .wait-key{color:#078371}.timing-legend .load-key{color:#9e6502}.water-row{display:grid;grid-template-columns:minmax(90px,210px) minmax(110px,1fr) 64px;gap:8px;align-items:center;padding:5px 0;font-size:.81rem}.water-row span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.water-row svg{width:100%;height:13px;display:block;background:var(--light);border-radius:3px}.water-row span:last-child{text-align:right;font-variant-numeric:tabular-nums}@media(max-width:620px){.expiry{grid-template-columns:1fr;padding:16px}.days{justify-self:start}.facts,.details,.protocols{grid-template-columns:1fr}.report-top,.report h3,.details,.chain,.protocols{padding-inline:16px}.checks{padding:0 16px 16px}.chain-end{padding-inline:16px}.chain li{grid-template-columns:1fr}.shell{width:calc(100% - 26px)}main{padding-top:36px}.tabs{padding:0 8px}.tabs button{padding:12px 9px 9px;font-size:.86rem}form{padding:16px}.form-line{grid-template-columns:1fr}.submit{justify-self:start}}
.dns-records{display:grid;gap:8px;white-space:normal}.dns-record{display:grid;grid-template-columns:12ch minmax(0,1fr);gap:10px;align-items:start}.dns-record+.dns-record{padding-top:8px;border-top:1px solid var(--line)}.dns-ttl{display:block;width:12ch;white-space:nowrap;font-family:ui-monospace,Consolas,monospace;font-variant-numeric:tabular-nums;color:var(--muted)}.dns-data{min-width:0}.dns-owner,.dns-value{display:block;overflow-wrap:anywhere;white-space:pre-wrap}.dns-owner{color:var(--muted);font-size:.77rem}.dns-value{font-family:ui-monospace,Consolas,monospace}.dns-spf{margin-top:5px;font-size:.81rem}.dns-spf ul{margin:3px 0 0;padding-left:17px}
.share-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px;margin:12px 0}.share-row button{border:1px solid var(--blue);border-radius:8px;background:var(--sheet);color:var(--blue);padding:7px 12px;font:inherit;font-weight:650;cursor:pointer}.share-row button:disabled{opacity:.6;cursor:wait}.share-row input{width:min(100%,36rem);padding:7px 9px;font-size:.85rem}.share-row p{margin:0}.share-row .hint{font-size:.84rem}.measured{font-size:.84rem;color:var(--muted);margin:7px 0 0}
.top-links{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:4px 16px}
</style>
</head>
<body>
<header><div class="shell top"><div class="brand"><i class="mark" aria-hidden="true"></i>Microscience</div><div class="top-links"><a class="source" href="<?= $language === 'en' ? '?lang=nl' : '?lang=en' ?>" lang="<?= $language === 'en' ? 'nl' : 'en' ?>"><?= $language === 'en' ? 'Nederlands' : 'English' ?></a><a class="source" href="https://github.com/dzaal/diagnose-tools"><?= $label('Broncode op GitHub') ?></a></div></div></header>
<main class="shell">
<h1><?= $label('Diagnosetools') ?></h1>
<p class="lead"><?= $label('Onderzoek DNS, domeinregistratie, certificaten, e-mail of de laadtijd van een webpagina.') ?></p>
<div class="surface">
<nav class="tabs" aria-label="<?= $label('Diagnosetools') ?>">
<button type="button" data-type="dns" aria-pressed="true">DNS</button>
<button type="button" data-type="ip" aria-pressed="false">IP Lookup</button>
<button type="button" data-type="whois" aria-pressed="false">WHOIS</button>
<button type="button" data-type="tls" aria-pressed="false">SSL/TLS</button>
<button type="button" data-type="dmarc" aria-pressed="false">DMARC</button>
<button type="button" data-type="smtp" aria-pressed="false">SMTP</button>
<button type="button" data-type="page" aria-pressed="false"><?= $label('Paginatest') ?></button>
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
const pageState=<?= json_encode($pageState,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_INVALID_UTF8_SUBSTITUTE) ?>;
const t=key=>pageState.strings[key]??key;
const locale=pageState.language==='nl'?'nl-NL':'en-GB';
const tools={
 ip:[t("Zoek IP-adres"),t("Bekijk publieke netwerkgegevens, ASN, locatie en reverse DNS.")],
 whois:[t("Zoek registratiegegevens"),t("Vul het geregistreerde domein in voor registrar, status, registratiedatums, nameservers en DNSSEC.")],
 dns:[t("Start DNS-analyse"),t("Bekijk publieke DNS-records, TTL en DNSSEC, per resolver: Cloudflare of Google.")],
 tls:[t("Start SSL-analyse"),t("Bekijk de TLS-verbinding, geldigheid, hostnamen en certificaatketen.")],
 dmarc:[t("Controleer DMARC"),t("Controleer de publicatie, syntaxis, het beleid en toestemming voor externe rapportage.")],
 smtp:[t("Test SMTP"),t("Meet de verbinding met de MX-servers en controleer reverse DNS, de banner en STARTTLS.")],
 page:[t("Meet de pagina"),t("Meet het document, doorverwijzingen en gevonden webbronnen met een waterval per request.")]
};
const byId=id=>document.getElementById(id);
const result=byId('result'),status=byId('status'),target=byId('target'),submit=byId('submit');
const tabs=[...document.querySelectorAll('[data-type]')];
let tool='dns',active=null,group=0;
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
function select(name,focus){
 if(active)active.abort();
 active=null;tool=name;submit.disabled=false;status.textContent='';status.className='';result.hidden=true;
 tabs.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.type===name)));
 const isPage=name==='page';
 byId('label').textContent=isPage?t("Pagina-URL"):name==='ip'?t("IP-adres"):t("Domeinnaam");
 target.placeholder=isPage?'https://example.com/':name==='ip'?'8.8.8.8':'example.com';
 tidyTarget();
 submit.textContent=tools[name][0];byId('hint').textContent=tools[name][1];
 if(focus)target.focus();
}
for(const button of tabs)button.addEventListener('click',()=>select(button.dataset.type,true));
const ns='http://www.w3.org/2000/svg';
function waterfall(rows,timings){
 const box=element('div',undefined,'water');box.append(element('h3',t("Timing per request")));
 const legend=element('div',undefined,'timing-legend');
 [['DNS','dns-key'],[t("Connect en TLS"),'conn-key'],[t("Wachten op antwoord"),'wait-key'],['Download','load-key']].forEach(([l,c])=>legend.append(element('span',l,c)));
 box.append(legend);
 const value=x=>parseFloat(x)||0, max=Math.max(1,...rows.map((r,i)=>(timings[i]||0)+value(r[4])+value(r[8])));
 for(const [i,row] of rows.entries()){
  if(row[8]==='—')continue;
  const dns=value(row[4]),connect=Math.max(value(row[5]),value(row[6])),wait=Math.max(0,value(row[7])-connect),load=Math.max(0,value(row[8])-value(row[7]));
  const label=element('span',row[1]);label.title=row[1];
  const line=element('div',undefined,'water-row'),svg=document.createElementNS(ns,'svg');
  svg.setAttribute('viewBox','0 0 600 13');svg.setAttribute('preserveAspectRatio','none');svg.setAttribute('aria-hidden','true');
  let offset=timings[i]||0;
  [dns,connect,wait,load].forEach((time,i)=>{
    const rect=document.createElementNS(ns,'rect');rect.setAttribute('x',offset*600/max);rect.setAttribute('width',time*600/max);
    rect.setAttribute('height',13);rect.setAttribute('fill',['#8558b5','#2877af','#078371','#9e6502'][i]);svg.append(rect);offset+=time;
  });
  line.append(label,svg,element('span',row[8]));box.append(line);
 }
 return box;
}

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
const day=t=>new Intl.DateTimeFormat(locale,{timeZone:'UTC',day:'numeric',month:'short',year:'numeric'}).format(t*1000);
const clock=t=>new Intl.DateTimeFormat(locale,{timeZone:'UTC',hour:'2-digit',minute:'2-digit'}).format(t*1000)+' UTC';
const badge=state=>{const b=element('span',{pass:'✓',warn:'!',fail:'✕'}[state]||'–','badge '+state);b.setAttribute('aria-hidden','true');return b;};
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
function pemButtons(cert){
 const box=element('div',undefined,'acts'),copy=element('button',t("Kopieer")),save=element('button','Download');
 copy.type=save.type='button';copy.setAttribute('aria-label',t("Kopieer certificaat ")+cert.name);save.setAttribute('aria-label',t("Download certificaat ")+cert.name);
 copy.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(cert.pem);copy.textContent=t("Gekopieerd");}catch{copy.textContent=t("Mislukt");}setTimeout(()=>copy.textContent=t("Kopieer"),1800);});
 save.addEventListener('click',()=>{const a=element('a');a.href=URL.createObjectURL(new Blob([cert.pem],{type:'application/x-pem-file'}));a.download=cert.name.replace(/^\*/,'wildcard').replace(/[^a-z0-9.-]+/gi,'-')+'.pem';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);});
 box.append(copy,save);return box;
}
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
 const checks=element('ul',undefined,'checks');c.checks.forEach(([state,text])=>{const li=element('li');li.append(badge(state),element('span',text));checks.append(li);});
 const names=element('ul',undefined,'names');c.names.forEach(n=>names.append(element('li',n)));
 const caa=data.caa.records===null?t("Niet gemeten"):data.caa.records.length?data.caa.records.join('\n'):t("Geen CAA-record");
 const chain=element('ol',undefined,'chain');
 c.chain.forEach(x=>{
  const li=element('li',undefined,x.role===t("Rootcertificaat")?'root':''),text=element('div');
  text.append(element('p',x.role,'role'),element('p',x.name+(x.org&&x.org!==x.name?' · '+x.org:'')),element('p',t("Ondertekend door ")+(x.issuer||'—'),'sub'),element('p',t("Geldig ")+day(x.from)+' – '+day(x.to),'sub'));
  li.append(text,pemButtons(x));chain.append(li);
 });
 box.append(top,row,checks,element('h3',t("Certificaatgegevens")),facts('details',[
  [t("Naam (CN)"),c.name],[t("Uitgever"),c.issuer],['Type',c.kind,{wide:true}],
  [t("Certificaatnamen (")+c.names.length+')',c.names.length?names:'—',{wide:true}],
  [t("Serienummer"),c.serial,{code:true}],[t("SHA-256-vingerafdruk"),c.sha256,{code:true}]]),
  element('h3',t("Beveiliging")),facts('details',[
  [t("Sleutel en handtekening"),c.key],[t("Verbinding"),c.connection],
  ['Certificate Transparency',c.scts===1?t("1 SCT in het certificaat"):c.scts+t(" SCT’s in het certificaat")],
  ['DNS CAA',caa,{sub:data.caa.records===null?'':data.caa.records.length?t("Van ")+data.caa.name:t("Elke certificaatautoriteit mag een certificaat uitgeven")}]]),
  element('h3',t("Certificaatketen")),chain);
 if(c.root)box.append(element('p',t("De keten eindigt bij ")+c.root+t(". Die stuurt de server niet mee, omdat browsers hem zelf hebben."),'chain-end'));
 if(data.protocols.length){
  const list=element('ul',undefined,'protocols');
  data.protocols.forEach(p=>{const li=element('li',undefined,p.state==='fail'?'fail':''),t=element('div');t.append(element('b',p.name),element('span',p.text));li.append(badge(p.state),t);list.append(li);});
  box.append(element('h3',t("Protocollen")),list);
 }
 return box;
}
function tlsReport(data){
 const out=data.failed.map(f=>element('p',f.ip+': '+f.error,'unreached'));
 if(data.certs.length===1)out.push(certificateReport(data,data.certs[0]));
 if(data.certs.length>1)out.push(...groupTabs(t("IP-adres"),data.certs.map(c=>({...c,label:c.ips.join(t(" en "))})),c=>certificateReport(data,c),0));
 return out;
}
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
function render(data){
 const outer=element('div',undefined,'result-head'),title=element('h2',data.title);title.id='report-title';
 outer.append(title,element('span',data.target,'target'));result.replaceChildren(outer);
 if(data.measured){
  const date=new Intl.DateTimeFormat(locale,{dateStyle:'medium',timeStyle:'short'}).format(data.measured*1000);
  result.append(element('p',t("Gemeten op ")+date,'measured'));
 }
 if(data.draft||data.shared)result.append(shareControls(data));
 else if('draft' in data)result.append(element('p',t("Delen is tijdelijk niet beschikbaar voor deze meting."),'hint'));
 if(data.summary){
  const summary=element('dl',undefined,'summary');
  data.summary.forEach(([label,value])=>{const cell=element('div');cell.append(element('dt',label),element('dd',value));summary.append(cell);});
  result.append(summary,waterfall(data.rows,data.timings||[]));
 }
 result.append(...(data.certs?tlsReport(data):data.groups?groupTabs('Resolver',data.groups,g=>resultTable(data.columns,g.rows),group,n=>{group=n;}):[resultTable(data.columns,data.rows)]));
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
byId('check').addEventListener('submit',async e=>{
 e.preventDefault();tidyTarget();
 if(active)active.abort();
 const task=new AbortController();active=task;submit.disabled=true;
 status.className='';status.textContent=t("Meting loopt…");result.hidden=true;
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
if(pageState.route){
 target.value=pageState.report?.target||pageState.route.host;
 select(pageState.route.tool,false);
 if(pageState.report)render(pageState.report);
}
if(pageState.error){status.className='error';status.textContent=pageState.error;}
</script>
</body>
</html>
