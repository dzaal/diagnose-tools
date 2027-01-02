<?php
declare(strict_types=1);

/**
 * Where the tools run and whose name they carry.
 *
 * There are two situations:
 *  1. On a RootPatrol status website. The tools are in <website>/diagnostics/ and RootPatrol writes ../data/index.json. That
 *     file says whether the tools are switched on, for which host name, and which name and logo belong at the top left
 *     (Settings › Public status pages in RootPatrol).
 *  2. On their own, for example with `php -S 127.0.0.1:8080 index.php`. There is no such file: the tools are always on, for
 *     every host name, with the name and logo below.
 *
 * To give a stand-alone copy another name, change NAME and LOGO here (and the address of the logo in the
 * Content-Security-Policy of index.php follows by itself).
 */
final class Site
{
    /** Name and logo without RootPatrol */
    public const NAME = 'Microscience';
    public const LOGO = 'https://microscience.nl/wp-content/uploads/microscience/microscience.svg';

    /** The mark of RootPatrol: shown on a status website that has no name or logo of its own yet */
    private const MARK = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='-2 -6 124 104' fill='none' stroke='#1749a8' stroke-linecap='round' stroke-linejoin='round'><path stroke-width='5.5' d='M8 53A52 52 0 0 1 112 53M60 1V52L49 65V91M60 25 44 41H32L24 56 10 64M44 41V58L29 69 20 82M44 58V75L37 86M60 25 76 41H88L96 56 110 64M76 41V58L91 69 100 82M76 58V75L83 86M60 52 70 65V80L76 87'/></svg>";

    /** The settings of RootPatrol, read once; null without RootPatrol */
    private static ?array $index = null;
    private static bool $read = false;

    /** The content of ../data/index.json, or null when these tools are not on a RootPatrol status website */
    private static function index(): ?array
    {
        if (self::$read) return self::$index;
        self::$read = true;
        $file = dirname(__DIR__).'/data/index.json';
        if (is_link($file) || !is_file($file)) return null;
        $data = json_decode((string)@file_get_contents($file), true);
        return self::$index = is_array($data) && isset($data['site']) ? $data : null;
    }

    /**
     * Whether the tools may answer this request.
     * A status website has many more names (status.<customer>): those show the status page of that customer and nothing else.
     */
    public static function open(string $host): bool
    {
        $index = self::index();
        if ($index === null) return true;
        return !empty($index['diagnostics']) && strtolower((string)preg_replace('/:\d+$/', '', $host)) === strtolower((string)$index['site']);
    }

    /** The language until a visitor chooses one: Dutch when the status pages are always Dutch, else English */
    public static function language(): string
    {
        return (self::index()['lang'] ?? '') === 'nl' ? 'nl' : 'en';
    }

    /**
     * What stands at the top left: ['name' => text, 'logo' => address of the picture or '', 'both' => show the name next to the logo].
     * The logo of the settings is a data: address, so it never asks another server for anything.
     */
    public static function brand(): array
    {
        $index = self::index();
        if ($index === null) return ['name' => self::NAME, 'logo' => self::LOGO, 'both' => false];
        $name = is_string($index['title'] ?? null) ? mb_substr(trim($index['title']), 0, 60) : '';
        $logo = is_string($index['logo'] ?? null) && preg_match('~^data:image/(?:png|jpeg|webp|svg\+xml);base64,[A-Za-z0-9+/]++={0,2}$~D', $index['logo']) ? $index['logo'] : '';
        if ($logo !== '') return ['name' => $name, 'logo' => $logo, 'both' => $name !== '' && ($index['logo_name'] ?? true) !== false];
        if ($name === self::NAME) return ['name' => $name, 'logo' => self::LOGO, 'both' => false];
        if ($name !== '') return ['name' => $name, 'logo' => '', 'both' => true];
        return ['name' => 'RootPatrol', 'logo' => 'data:image/svg+xml,'.rawurlencode(self::MARK), 'both' => true];
    }

    /**
     * A folder for temporary files that belongs to this website alone, or null when that is not possible.
     * The system's temporary folder is shared with other websites: a folder there that somebody else made is refused.
     */
    public static function privateFolder(string $name): ?string
    {
        $folder = sys_get_temp_dir().'/'.$name.'-'.substr(hash('sha256', __DIR__), 0, 16);
        return self::own($folder) ? $folder : null;
    }

    /** Makes the folder when needed; true when it is a real folder of this user */
    public static function own(string $folder): bool
    {
        if (is_link($folder) || (!is_dir($folder) && !@mkdir($folder, 0700) && !is_dir($folder))) return false;
        clearstatcache(true, $folder);
        return !is_link($folder) && (!function_exists('posix_geteuid') || fileowner($folder) === posix_geteuid());
    }

    /** data/diagnostics/ of the status website, which the web server gives to nobody; null without RootPatrol */
    public static function dataFolder(): ?string
    {
        return self::index() === null ? null : dirname(__DIR__).'/data/diagnostics';
    }
}
