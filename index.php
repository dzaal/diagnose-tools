<?php
declare(strict_types=1);

require __DIR__.'/Diagnostics.php';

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
        if (!is_array($input) || !is_string($input['target']??null) || !is_string($input['tool']??null)) throw new InvalidArgumentException('Vul een domeinnaam of URL in.');
        if (!in_array($input['tool'],['dns','tls','dmarc','smtp','page'],true)) throw new InvalidArgumentException('Kies een diagnosetool.');
        $target=$input['tool']==='page'?Diagnostics::url(trim($input['target'])):Diagnostics::host($input['target']);
        if(!allowedRequest()){ http_response_code(429); throw new RuntimeException('De tijdelijke limiet is bereikt. Probeer het over een minuut opnieuw.'); }
        $d=new Diagnostics();
        $result=match($input['tool']){
            'dns'=>$d->dns($target), 'tls'=>$d->tls($target), 'dmarc'=>$d->dmarc($target), 'smtp'=>$d->smtp($target), 'page'=>$d->page($target)
        };
        echo json_encode(['ok'=>true,'target'=>$target]+$result,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (InvalidArgumentException|RuntimeException $e) {
        if (http_response_code()===200 || http_response_code()===false) http_response_code(422);
        echo json_encode(['error'=>$e->getMessage()],JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (Throwable) {
        http_response_code(500);
        echo '{"error":"De meting kon niet worden afgerond."}';
    }
    exit;
}
if (($_SERVER['REQUEST_METHOD']??'GET')!=='GET' && ($_SERVER['REQUEST_METHOD']??'')!=='HEAD') { http_response_code(405); exit; }
$nonce=base64_encode(random_bytes(18));
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="nl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Diagnosetools · Microscience</title>
<style nonce="<?= $nonce ?>">
:root{color-scheme:light;--paper:#f5f7fb;--sheet:#fff;--ink:#122039;--muted:#52647c;--line:#d5dfec;--blue:#1749a8;--light:#e9f1ff;--green:#006646;--red:#a0222c;--orange:#875101}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}a{color:var(--blue)}.shell{width:min(1160px,100% - 48px);margin:auto}header{border-bottom:1px solid var(--line);background:var(--sheet)}.top{min-height:72px;display:flex;align-items:center;justify-content:space-between;gap:12px}.brand{display:flex;align-items:center;gap:12px;font-weight:720;letter-spacing:-.03em}.mark{width:26px;height:26px;border:2px solid var(--blue);border-radius:8px;display:grid;place-items:center}.mark:after{content:"";width:10px;height:10px;background:var(--blue);border-radius:4px;box-shadow:4px 4px 0 #c0d2f6}.source{font-size:.875rem;text-decoration:none}.source:hover{text-decoration:underline}main{padding:60px 0 64px}h1{font-size:clamp(2.5rem,5vw,4.6rem);line-height:1;letter-spacing:-.065em;margin:0 0 12px}h2{font-size:1.55rem;letter-spacing:-.035em;margin:0}.lead{color:var(--muted);max-width:60ch;margin:0 0 36px}.surface{background:var(--sheet);border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 34px #142b5710;overflow:hidden}.tabs{display:flex;flex-wrap:wrap;gap:0;padding:0 22px;border-bottom:1px solid var(--line)}.tabs button{border:0;border-bottom:3px solid transparent;background:transparent;color:var(--muted);padding:16px 15px 13px;font:inherit;font-weight:650;cursor:pointer}.tabs button[aria-pressed=true]{border-bottom-color:var(--blue);color:var(--blue)}button:focus-visible,input:focus-visible,a:focus-visible{outline:2px solid var(--blue);outline-offset:3px}.subtabs{display:flex;flex-wrap:wrap;margin-top:14px;border-bottom:1px solid var(--line)}.subtabs button{border:0;border-bottom:3px solid transparent;background:transparent;color:var(--muted);padding:10px 15px 8px;font:inherit;font-weight:650;cursor:pointer}.subtabs button[aria-selected=true]{border-bottom-color:var(--blue);color:var(--blue)}form{padding:24px}.form-line{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:start}label{display:block;font-weight:650;margin-bottom:8px}input{width:100%;min-width:0;padding:13px 15px;border:1px solid #aebed4;border-radius:8px;background:#fcfdff;color:var(--ink);font:inherit}.submit{background:var(--blue);color:#fff;border:1px solid var(--blue);border-radius:8px;padding:13px 20px;font:inherit;font-weight:700;cursor:pointer}.submit:disabled{opacity:.62;cursor:wait}.hint{color:var(--muted);font-size:.91rem;margin:10px 0 0}#status{min-height:1.5em;margin:20px 0 0;color:var(--muted)}#status.error{color:var(--red)}#result{margin-top:24px}.result-head{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap}.target{font-size:.9rem;overflow-wrap:anywhere;color:var(--muted);font-family:ui-monospace,Consolas,monospace}.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--sheet);margin:14px 0}.table-wrap table{border-collapse:collapse;width:100%;font-size:.88rem}.table-wrap th{color:#314861;background:#eaf0f8}.table-wrap th,.table-wrap td{text-align:left;padding:10px 13px;border-bottom:1px solid var(--line);vertical-align:top}.table-wrap td{white-space:pre-wrap;overflow-wrap:anywhere;min-width:95px}.table-wrap td:last-child{min-width:200px}.names{list-style:none;margin:0;padding:0;columns:13rem;column-gap:28px;white-space:normal}.names li{break-inside:avoid;padding:1px 0}.table-wrap tr:last-child td{border-bottom:0}.pass{color:var(--green);font-weight:750}.fail{color:var(--red);font-weight:750}.warn{color:var(--orange);font-weight:750}.summary{display:flex;gap:14px 28px;flex-wrap:wrap;padding:16px 0 4px;margin:0}.summary div{min-width:100px}.summary dt{font-size:.82rem;color:var(--muted)}.summary dd{margin:0;font-size:1.4rem;font-weight:700}.water{margin:18px 0}.water h3{margin:0 0 10px}.timing-legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);font-size:.82rem}.timing-legend span:before{content:"";display:inline-block;width:10px;height:10px;margin-right:5px;border-radius:2px;background:currentColor}.timing-legend .dns-key{color:#8558b5}.timing-legend .conn-key{color:#2877af}.timing-legend .wait-key{color:#078371}.timing-legend .load-key{color:#9e6502}.water-row{display:grid;grid-template-columns:minmax(90px,210px) minmax(110px,1fr) 64px;gap:8px;align-items:center;padding:5px 0;font-size:.81rem}.water-row span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.water-row svg{width:100%;height:13px;display:block;background:var(--light);border-radius:3px}.water-row span:last-child{text-align:right;font-variant-numeric:tabular-nums}@media(max-width:620px){.shell{width:calc(100% - 26px)}main{padding-top:36px}.tabs{padding:0 8px}.tabs button{padding:12px 9px 9px;font-size:.86rem}form{padding:16px}.form-line{grid-template-columns:1fr}.submit{justify-self:start}}
</style>
</head>
<body>
<header><div class="shell top"><div class="brand"><i class="mark" aria-hidden="true"></i>Microscience</div><a class="source" href="https://github.com/dzaal/diagnose-tools">Broncode op GitHub</a></div></header>
<main class="shell">
<h1>Diagnosetools</h1>
<p class="lead">Onderzoek DNS, certificaten, e-mail of de laadtijd van een webpagina.</p>
<div class="surface">
<nav class="tabs" aria-label="Diagnosetools">
<button type="button" data-type="dns" aria-pressed="true">DNS</button>
<button type="button" data-type="tls" aria-pressed="false">SSL/TLS</button>
<button type="button" data-type="dmarc" aria-pressed="false">DMARC</button>
<button type="button" data-type="smtp" aria-pressed="false">SMTP</button>
<button type="button" data-type="page" aria-pressed="false">Paginatest</button>
</nav>
<form id="check">
<label for="target" id="label">Domeinnaam</label>
<div class="form-line"><input id="target" name="target" required placeholder="example.com" inputmode="url" autocomplete="off" spellcheck="false" maxlength="1400" aria-describedby="hint"><button class="submit" id="submit" type="submit">Start DNS-analyse</button></div>
<p class="hint" id="hint">Bekijk publieke DNS-records, TTL en DNSSEC, per resolver: Cloudflare of Google.</p>
</form>
</div>
<p id="status" role="status" aria-live="polite"></p>
<section id="result" aria-labelledby="report-title" hidden></section>
</main>
<script nonce="<?= $nonce ?>">
'use strict';
const tools={
 dns:['Start DNS-analyse','Bekijk publieke DNS-records, TTL en DNSSEC, per resolver: Cloudflare of Google.'],
 tls:['Start SSL-analyse','Bekijk de TLS-verbinding, geldigheid, hostnamen en certificaatketen.'],
 dmarc:['Controleer DMARC','Controleer de publicatie, syntaxis, het beleid en toestemming voor externe rapportage.'],
 smtp:['Test SMTP','Meet de verbinding met de MX-servers en controleer reverse DNS, de banner en STARTTLS.'],
 page:['Meet de pagina','Meet het document, doorverwijzingen en gevonden webbronnen met een waterval per request.']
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
function select(name,focus){
 if(active)active.abort();
 active=null;tool=name;submit.disabled=false;status.textContent='';status.className='';result.hidden=true;
 tabs.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.type===name)));
 const isPage=name==='page';
 byId('label').textContent=isPage?'Pagina-URL':'Domeinnaam';
 target.placeholder=isPage?'https://example.com/':'example.com';
 if(!isPage&&target.value.includes('://')){try{target.value=new URL(target.value).hostname;}catch{}}
 submit.textContent=tools[name][0];byId('hint').textContent=tools[name][1];
 if(focus)target.focus();
}
for(const button of tabs)button.addEventListener('click',()=>select(button.dataset.type,true));
const ns='http://www.w3.org/2000/svg';
function waterfall(rows,timings){
 const box=element('div',undefined,'water');box.append(element('h3','Timing per request'));
 const legend=element('div',undefined,'timing-legend');
 [['DNS','dns-key'],['Connect en TLS','conn-key'],['Wachten op antwoord','wait-key'],['Download','load-key']].forEach(([l,c])=>legend.append(element('span',l,c)));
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
function resultTable(columns,rows){
 const table=element('table'),wrap=element('div',undefined,'table-wrap');
 wrap.tabIndex=0;wrap.setAttribute('aria-label','Meetresultaten');
 const head=table.createTHead().insertRow();
 columns.forEach(column=>{const th=element('th',column);th.scope='col';head.append(th);});
 const body=table.createTBody();
 rows.forEach(row=>{const tr=body.insertRow();row.forEach((value,i)=>{
   const td=tr.insertCell();
   // A list (the names of a certificate) goes in columns
   if(Array.isArray(value)){const list=element('ul',undefined,'names');value.forEach(v=>list.append(element('li',v)));td.append(list);return;}
   td.textContent=value;
   const cls=['Pass','OK'].includes(value)?'pass':value==='Fail'?'fail':value==='Waarschuwing'?'warn':'';
   if(i<3&&cls)td.className=cls;
 });});
 wrap.append(table);return wrap;
}
// One tab per group (a DNS resolver); the chosen tab stays for the next measurement
function groupTabs(columns,groups){
 const bar=element('div',undefined,'subtabs'),panel=element('div'),all=[];
 bar.setAttribute('role','tablist');bar.setAttribute('aria-label','Resolver');
 panel.id='group-panel';panel.setAttribute('role','tabpanel');
 const show=(n,focus)=>{
  group=n;
  all.forEach((b,i)=>{b.setAttribute('aria-selected',String(i===n));b.tabIndex=i===n?0:-1;});
  panel.setAttribute('aria-labelledby',all[n].id);panel.replaceChildren(resultTable(columns,groups[n].rows));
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
 show(Math.min(group,groups.length-1));
 return [bar,panel];
}
function render(data){
 const outer=element('div',undefined,'result-head'),title=element('h2',data.title);title.id='report-title';
 outer.append(title,element('span',data.target,'target'));result.replaceChildren(outer);
 if(data.summary){
  const summary=element('dl',undefined,'summary');
  data.summary.forEach(([label,value])=>{const cell=element('div');cell.append(element('dt',label),element('dd',value));summary.append(cell);});
  result.append(summary,waterfall(data.rows,data.timings||[]));
 }
 result.append(...(data.groups?groupTabs(data.columns,data.groups):[resultTable(data.columns,data.rows)]));
 if(data.note)result.append(element('p',data.note,'hint'));
 result.hidden=false;
}
byId('check').addEventListener('submit',async e=>{
 e.preventDefault();
 if(active)active.abort();
 const task=new AbortController();active=task;submit.disabled=true;
 status.className='';status.textContent='Meting loopt…';result.hidden=true;
 try{
  const response=await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({tool,target:target.value.trim()}),signal:task.signal});
  const data=await response.json();
  if(!response.ok||!data.ok)throw new Error(data.error||'De meting is mislukt.');
  if(active!==task)return;
  render(data);status.textContent='Meting afgerond.';
 }catch(error){
  if(active!==task)return;
  status.className='error';status.textContent=error instanceof SyntaxError?'De meting gaf geen leesbaar antwoord.':error.message;
 }finally{if(active===task){active=null;submit.disabled=false;}}
});
</script>
</body>
</html>
