<?php
declare(strict_types=1);

/**
 * Shared reports: a measurement at an address of its own, such as /dns/example.com/<id>.
 *
 * Every finished measurement is kept for an hour as a draft. Only when the visitor clicks "Share report" does the draft become
 * a report, which stays for a week. Both are small compressed JSON files with a random id of 96 bits in their name: who does
 * not have the link cannot find the report. Old files are removed while new ones are written; there is no scheduled task.
 *
 * Where the files are, first match:
 *  1. the folder in the environment variable MICROSCIENCE_REPORT_DIR
 *  2. .diagnose-reports next to the document root, when that folder exists
 *  3. data/diagnostics/ of a RootPatrol status website
 *  4. a folder of its own in the system's temporary folder (reports can be gone after a restart)
 */
final class Reports
{
    /** Tool => the word for it in the address. "paginatest" stays: links that were shared keep working */
    private const SLUGS = ['dns'=>'dns','tls'=>'ssl','dmarc'=>'dmarc','smtp'=>'smtp','whois'=>'whois','page'=>'paginatest','ip'=>'ip'];
    private const DRAFT_TTL = 3600;            // seconds a measurement can still be shared
    private const SHARE_TTL = 604800;          // seconds a shared report stays: 7 days
    private const MAX_COMPRESSED = 262144;     // bytes of one file
    private const MAX_UNCOMPRESSED = 4000000;  // bytes of one report; also the guard against a file that grows while unpacking
    private const MAX_FILES = 2400;            // all files together also stay under 96 MB, see draft()

    /** '' when there is no safe folder: measuring works, sharing does not */
    private string $folder;

    /** $folder is for tests; normally the folder is chosen as described above */
    public function __construct(?string $folder = null)
    {
        $configured = getenv('MICROSCIENCE_REPORT_DIR');
        $docroot = realpath((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        $private = $docroot ? dirname($docroot).'/.diagnose-reports' : '';
        $this->folder = $folder ?? ($configured ?: (is_dir($private) ? $private : $this->ownFolder()));
    }

    /** Places 3 and 4 of the list above */
    private function ownFolder(): string
    {
        $data = Site::dataFolder();
        if ($data !== null && Site::own($data)) return $data;
        return Site::privateFolder('microscience-reports') ?? '';
    }

    /** Whether this can be an id of ours. Ids become file names, so nothing else may pass */
    private static function idValid(string $id): bool
    {
        return (bool)preg_match('/^[A-Za-z0-9_-]{16}$/D',$id);
    }

    /** The address of a report taken apart: ['tool', 'host', 'id'], id '' for an address without a report; null for any other address */
    public static function route(string $path): ?array
    {
        if (!preg_match('~^/(?:diagnostics/)?(dns|ssl|dmarc|smtp|whois|paginatest|ip)/([a-z0-9.:-]{1,253})(?:/([A-Za-z0-9_-]{16}))?/?$~D',$path,$m)) return null;
        try { $host = $m[1]==='ip' ? Diagnostics::ipAddress($m[2]) : Diagnostics::host($m[2]); }
        catch (InvalidArgumentException) { return null; }
        return ['tool'=>array_search($m[1],self::SLUGS,true),'host'=>$host,'id'=>$m[3] ?? ''];
    }

    /** The file of a draft or a shared report */
    private function path(string $id,bool $published): string
    {
        return $this->folder.'/'.($published?'report-':'draft-').$id.'.json.gz';
    }

    /** Waits until no other request is writing. Returns the open lock file, which the caller closes, or false */
    private function lock()
    {
        if ($this->folder==='') return false;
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

    /** An address without what comes after ? or #: that part can hold a login or personal data */
    private static function withoutQuery(string $url): string
    {
        return explode('?',explode('#',$url,2)[0],2)[0];
    }

    /**
     * Keeps a measurement so that it can be shared, and removes old files. Returns its id, or null when it cannot be kept.
     * Of a page test the query strings are left out of every address.
     */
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

    /** A stored report, or null when it is not there, too old, too large or damaged */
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

    /** Makes a draft a shared report and returns its address. A second time gives the same address */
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

    /** The report of an address from route(); tool and host have to be those of the report */
    public function load(array $route): ?array
    {
        $record=$this->read($route['id'],true);
        return $record && $record['tool']===$route['tool'] && $record['host']===$route['host'] ? $record : null;
    }
}
