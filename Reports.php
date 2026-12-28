<?php
declare(strict_types=1);

final class Reports
{
    private const SLUGS = ['dns'=>'dns','tls'=>'ssl','dmarc'=>'dmarc','smtp'=>'smtp','whois'=>'whois','page'=>'paginatest','ip'=>'ip'];
    private const DRAFT_TTL = 3600;
    private const SHARE_TTL = 604800;
    private const MAX_COMPRESSED = 262144;
    private const MAX_UNCOMPRESSED = 4000000;
    private const MAX_FILES = 2400;
    private string $folder;

    public function __construct(?string $folder = null)
    {
        $configured = getenv('MICROSCIENCE_REPORT_DIR');
        $docroot = realpath((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        $private = $docroot ? dirname($docroot).'/.diagnose-reports' : '';
        $this->folder = $folder ?? ($configured ?: (is_dir($private) ? $private : sys_get_temp_dir().'/microscience-reports-'.substr(hash('sha256',__DIR__),0,16)));
    }

    private static function idValid(string $id): bool
    {
        return (bool)preg_match('/^[A-Za-z0-9_-]{16}$/D',$id);
    }

    public static function route(string $path): ?array
    {
        if (!preg_match('~^/(?:diagnostics/)?(dns|ssl|dmarc|smtp|whois|paginatest|ip)/([a-z0-9.:-]{1,253})(?:/([A-Za-z0-9_-]{16}))?/?$~D',$path,$m)) return null;
        try { $host = $m[1]==='ip' ? Diagnostics::ipAddress($m[2]) : Diagnostics::host($m[2]); }
        catch (InvalidArgumentException) { return null; }
        return ['tool'=>array_search($m[1],self::SLUGS,true),'host'=>$host,'id'=>$m[3] ?? ''];
    }

    private function path(string $id,bool $published): string
    {
        return $this->folder.'/'.($published?'report-':'draft-').$id.'.json.gz';
    }

    private function lock()
    {
        if (!is_dir($this->folder) && !@mkdir($this->folder,0700,true) && !is_dir($this->folder)) return false;
        if (is_link($this->folder)) return false;
        $lockPath=$this->folder.'/write.lock';
        if (is_link($lockPath)) return false;
        $handle=@fopen($lockPath,'c');
        if (!$handle) return false;
        if (flock($handle,LOCK_EX)) return $handle;
        fclose($handle);
        return false;
    }

    private static function withoutQuery(string $url): string
    {
        return explode('?',explode('#',$url,2)[0],2)[0];
    }

    public function draft(string $tool,string $target,array $report): ?string
    {
        if (!isset(self::SLUGS[$tool])) return null;
        $host = $tool==='page' ? (string)parse_url($target,PHP_URL_HOST) : $target;
        if ($tool==='page') {
            $target = self::withoutQuery($target);
            foreach ($report['rows'] ?? [] as $i=>$row) if (isset($row[1]) && is_string($row[1])) $report['rows'][$i][1]=self::withoutQuery($row[1]);
            foreach ($report['requests'] ?? [] as $i=>$request) $report['requests'][$i]['url']=self::withoutQuery((string)($request['url'] ?? ''));
            foreach ($report['advice'] ?? [] as $i=>$point) $report['advice'][$i]['files']=array_map(static fn($url): string=>self::withoutQuery((string)$url),$point['files'] ?? []);
            if (isset($report['final'])) $report['final']=self::withoutQuery((string)$report['final']);
        }
        try { $host=$tool==='ip'?Diagnostics::ipAddress($host):Diagnostics::host($host); }
        catch (InvalidArgumentException) { return null; }
        $entry=['tool'=>$tool,'host'=>$host,'target'=>$target,'measured'=>time(),'report'=>$report];
        $json=json_encode($entry,JSON_INVALID_UTF8_SUBSTITUTE);
        if (!is_string($json) || strlen($json)>self::MAX_UNCOMPRESSED) return null;
        $compressed=gzencode($json,5);
        if (!is_string($compressed) || strlen($compressed)>self::MAX_COMPRESSED) return null;
        $lock=$this->lock();
        if (!$lock) return null;
        try {
            $now=time(); $kept=0; $bytes=0;
            foreach (glob($this->folder.'/*.json.gz') ?: [] as $file) {
                if (!preg_match('/^(report|draft)-[A-Za-z0-9_-]{16}\.json\.gz$/D',basename($file),$m) || is_link($file)) continue;
                $mtime=@filemtime($file);
                $ttl=$m[1]==='report'?self::SHARE_TTL:self::DRAFT_TTL;
                if ($mtime!==false && $mtime+$ttl<$now && @unlink($file)) continue;
                $kept++;
                $bytes+=(int)@filesize($file);
            }
            if ($kept>=self::MAX_FILES || $bytes+strlen($compressed)>96*1024*1024) return null;
            $id=rtrim(strtr(base64_encode(random_bytes(12)),'+/','-_'),'=');
            $file=$this->path($id,false);
            $out=@fopen($file,'xb');
            if (!$out) return null;
            @chmod($file,0600);
            try { $written=fwrite($out,$compressed); }
            finally { fclose($out); }
            if ($written!==strlen($compressed)) { @unlink($file); return null; }
            return $id;
        } finally { fclose($lock); }
    }

    private function read(string $id,bool $published): ?array
    {
        if (!self::idValid($id)) return null;
        $file=$this->path($id,$published);
        $ttl=$published?self::SHARE_TTL:self::DRAFT_TTL;
        if (is_link($file) || !is_file($file) || (int)@filemtime($file)+$ttl<time()) return null;
        $bytes=@file_get_contents($file,false,null,0,self::MAX_COMPRESSED+1);
        if (!is_string($bytes) || strlen($bytes)>self::MAX_COMPRESSED) return null;
        $json=@gzdecode($bytes,self::MAX_UNCOMPRESSED);
        $record=is_string($json)?json_decode($json,true):null;
        return is_array($record) && isset(self::SLUGS[$record['tool'] ?? ''],$record['host'],$record['target'],$record['measured'],$record['report']) ? $record : null;
    }

    public function publish(string $id): ?string
    {
        if (!self::idValid($id)) return null;
        $lock=$this->lock();
        if (!$lock) return null;
        try {
            $record=$this->read($id,true);
            if (!$record) {
                $record=$this->read($id,false);
                if (!$record || !@rename($this->path($id,false),$this->path($id,true))) return null;
                @touch($this->path($id,true));
            }
            return '/'.self::SLUGS[$record['tool']].'/'.$record['host'].'/'.$id;
        } finally { fclose($lock); }
    }

    public function load(array $route): ?array
    {
        $record=$this->read($route['id'],true);
        return $record && $record['tool']===$route['tool'] && $record['host']===$route['host'] ? $record : null;
    }
}
