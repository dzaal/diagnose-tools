<?php
/**
 * Plugin Name: Microscience Diagnostics
 * Plugin URI: https://github.com/dzaal/diagnose-tools/tree/wordpress-plugin
 * Description: DNS, IP lookup, WHOIS, SSL/TLS, DMARC, SMTP and page diagnostics from your WordPress server.
 * Version: 1.1.4
 * Requires PHP: 8.2
 * Author: Microscience
 * Author URI: https://microscience.nl/
 * Text Domain: microscience-diagnostics
 */

defined('ABSPATH') || exit;

final class Microscience_Diagnostics_Plugin
{
    private const VERSION = '1.1.4';
    private const KEY_OPTION = 'microscience_diagnostics_ipapi_key';
    private const KEY_ACTION = 'microscience_diagnostics_save_ipapi';
    private const TEMPLATE = 'microscience-diagnostics-blank.php';
    private const TOOLS = [
        'dns' => 'DNS',
        'ip' => 'IP Lookup',
        'whois' => 'WHOIS',
        'tls' => 'SSL/TLS',
        'dmarc' => 'DMARC',
        'smtp' => 'SMTP',
        'page' => 'Page test',
    ];

    private const QUERY = 'microscience_diagnostics';
    private const OPTION = 'microscience_diagnostics_public';

    public static function boot(): void
    {
        add_action('admin_menu', [self::class, 'menu']);
        add_action('admin_init', [self::class, 'settings']);
        add_action('parse_request', [self::class, 'serve'], 0);
        add_action('admin_post_' . self::KEY_ACTION, [self::class, 'saveIpApiKey']);
        add_filter('theme_page_templates', [self::class, 'pageTemplates']);
        add_filter('template_include', [self::class, 'pageTemplate'], 99);
        add_shortcode('microscience_diagnostics', [self::class, 'shortcode']);
        foreach (array_keys(self::TOOLS) as $tool) {
            add_shortcode('microscience_' . $tool, static fn(): string => self::shortcode(['tool' => $tool]));
        }
    }

    public static function menu(): void
    {
        add_management_page(
            __('Microscience Diagnostics', 'microscience-diagnostics'),
            __('Microscience Diagnostics', 'microscience-diagnostics'),
            'manage_options',
            self::QUERY,
            [self::class, 'adminPage']
        );
    }

    public static function settings(): void
    {
        register_setting(self::QUERY, self::OPTION, [
            'type' => 'boolean',
            'default' => false,
            'sanitize_callback' => static fn($value): bool => $value === '1' || $value === true,
        ]);
    }

    public static function pageTemplates(array $templates): array
    {
        $templates[self::TEMPLATE] = __('Diagnostics — Blank', 'microscience-diagnostics');
        return $templates;
    }

    public static function pageTemplate(string $template): string
    {
        if (is_page() && get_page_template_slug(get_queried_object_id()) === self::TEMPLATE) {
            return __DIR__ . '/includes/blank-page.php';
        }
        return $template;
    }

    public static function saveIpApiKey(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('Administrator access is required.', 'microscience-diagnostics'), '', ['response' => 403]);
        }
        check_admin_referer(self::KEY_ACTION);
        $submitted = $_POST['ipapi_key'] ?? '';
        $key = is_string($submitted) ? trim(wp_unslash($submitted)) : '';
        $notice = 'unchanged';
        if (($_POST['remove_ipapi_key'] ?? '') === '1') {
            delete_option(self::KEY_OPTION);
            $notice = 'removed';
        } elseif ($key !== '') {
            if (preg_match('/^[A-Za-z0-9_.-]{1,256}$/D', $key)) {
                update_option(self::KEY_OPTION, $key, false);
                $notice = 'saved';
            } else {
                $notice = 'invalid';
            }
        }
        wp_safe_redirect(add_query_arg(['page' => self::QUERY, 'ipapi_status' => $notice], admin_url('tools.php')));
        exit;
    }

    private static function ipApiSettings(): void
    {
        $configured = (string) get_option(self::KEY_OPTION, '') !== '';
        $status = $_GET['ipapi_status'] ?? '';
        $messages = [
            'saved' => __('IP Lookup key saved.', 'microscience-diagnostics'),
            'removed' => __('IP Lookup key removed.', 'microscience-diagnostics'),
            'invalid' => __('Enter a valid ipapi.is API key.', 'microscience-diagnostics'),
        ];
        ?>
        <h2><?php esc_html_e('IP Lookup', 'microscience-diagnostics'); ?></h2>
        <?php if (is_string($status) && isset($messages[$status])) : ?>
            <p role="status"><?php echo esc_html($messages[$status]); ?></p>
        <?php endif; ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <input type="hidden" name="action" value="<?php echo esc_attr(self::KEY_ACTION); ?>">
            <?php wp_nonce_field(self::KEY_ACTION); ?>
            <label for="microscience-ipapi-key"><?php esc_html_e('ipapi.is API key', 'microscience-diagnostics'); ?></label>
            <input type="password" id="microscience-ipapi-key" name="ipapi_key" class="regular-text" autocomplete="new-password" maxlength="256" aria-describedby="microscience-ipapi-description">
            <p id="microscience-ipapi-description"><?php esc_html_e('Basic IP Lookup works without a key. An ipapi.is key adds network details and signals for hosting providers, VPNs, proxies, Tor and reported abuse.', 'microscience-diagnostics'); ?></p>
            <p><?php
                printf(
                    esc_html__('%1$s or %2$s. Copy a lookup-only API key from the dashboard and paste it here.', 'microscience-diagnostics'),
                    '<a href="https://ipapi.is/app/signup">' . esc_html__('Create an ipapi.is account', 'microscience-diagnostics') . '</a>',
                    '<a href="https://ipapi.is/app/">' . esc_html__('open the ipapi.is dashboard', 'microscience-diagnostics') . '</a>'
                );
            ?></p>
            <?php if ($configured) : ?>
                <p><?php esc_html_e('A WordPress key is saved. Leave the field blank to keep it.', 'microscience-diagnostics'); ?></p>
                <p><label><input type="checkbox" name="remove_ipapi_key" value="1"> <?php esc_html_e('Remove the saved key', 'microscience-diagnostics'); ?></label></p>
            <?php endif; ?>
            <?php submit_button(__('Save IP Lookup key', 'microscience-diagnostics'), 'secondary', 'submit', false); ?>
        </form>
        <?php
    }

    private static function shortcodeList(): void
    {
        ?>
        <h2><?php esc_html_e('Shortcodes', 'microscience-diagnostics'); ?></h2>
        <p><code>[microscience_diagnostics]</code> <?php esc_html_e('All seven tools', 'microscience-diagnostics'); ?></p>
        <ul>
            <?php foreach (self::TOOLS as $tool => $label) : ?>
                <li><code>[microscience_<?php echo esc_html($tool); ?>]</code> <?php echo esc_html($label); ?></li>
            <?php endforeach; ?>
        </ul>
        <p><?php esc_html_e('You can also select a tool with the tool attribute.', 'microscience-diagnostics'); ?> <code>[microscience_diagnostics tool="ip"]</code></p>
        <p><?php esc_html_e('Choose the Diagnostics — Blank page template for a transparent page containing only its content.', 'microscience-diagnostics'); ?></p>
        <?php
    }

    private static function endpoint(): string
    {
        return add_query_arg(self::QUERY, '1', home_url('/'));
    }

    private static function publicAccess(): bool
    {
        return (bool) get_option(self::OPTION, false);
    }

    private static function missingExtensions(): array
    {
        return array_values(array_filter(['curl', 'dom', 'openssl', 'zlib'], static function (string $extension): bool {
            return !extension_loaded($extension);
        }));
    }

    public static function adminPage(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        ?>
        <div class="wrap">
            <h1><?php esc_html_e('Microscience Diagnostics', 'microscience-diagnostics'); ?></h1>
            <form method="post" action="options.php">
                <?php settings_fields(self::QUERY); ?>
                <p>
                    <input type="hidden" name="<?php echo esc_attr(self::OPTION); ?>" value="0">
                    <label>
                        <input type="checkbox" name="<?php echo esc_attr(self::OPTION); ?>" value="1" <?php checked(self::publicAccess()); ?>>
                        <?php esc_html_e('Allow visitors to run diagnostics', 'microscience-diagnostics'); ?>
                    </label>
                </p>
                <?php submit_button(__('Save access settings', 'microscience-diagnostics'), 'secondary', 'submit', false); ?>
            </form>
            <?php
            self::ipApiSettings();
            self::shortcodeList();
            $missing = self::missingExtensions();
            if ($missing) {
                echo '<p class="notice notice-error">';
                echo esc_html(sprintf(__('Required PHP extensions: %s', 'microscience-diagnostics'), implode(', ', $missing)));
                echo '</p>';
            } else {
                echo self::console();
            }
            ?>
        </div>
        <?php
    }

    public static function shortcode(array|string $attributes = []): string
    {
        if ((!self::publicAccess() && !current_user_can('manage_options')) || self::missingExtensions()) {
            return '';
        }
        $attributes = shortcode_atts(['tool' => ''], (array) $attributes, 'microscience_diagnostics');
        $tool = strtolower(trim((string) $attributes['tool']));
        if ($tool !== '' && !isset(self::TOOLS[$tool])) {
            return '';
        }
        return self::console($tool);
    }

    private static function console(string $tool = ''): string
    {
        wp_enqueue_script(
            'microscience-diagnostics-frame',
            plugins_url('assets/frame.js', __FILE__),
            [],
            self::VERSION,
            true
        );
        $endpoint = self::endpoint();
        $url = $tool === '' ? $endpoint : add_query_arg('diagnostics_tool', $tool, $endpoint);
        $title = $tool === '' ? __('Microscience Diagnostics', 'microscience-diagnostics') : self::TOOLS[$tool];
        return sprintf(
            '<div class="microscience-diagnostics-console"><iframe class="microscience-diagnostics-frame" title="%1$s" src="%2$s" referrerpolicy="no-referrer" allow="clipboard-write" width="100%%" height="420" style="display:block;width:100%%;border:0;background:transparent"></iframe></div>',
            esc_attr($title),
            esc_url($url)
        );
    }

    public static function serve(): void
    {
        if (($_GET[self::QUERY] ?? null) !== '1') {
            return;
        }
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
        nocache_headers();
        if (!self::publicAccess() && !current_user_can('manage_options')) {
            wp_die(esc_html__('Sign in as a site administrator to use diagnostics.', 'microscience-diagnostics'), '', ['response' => 403]);
        }
        if (self::missingExtensions()) {
            wp_die(esc_html__('The diagnostics PHP extensions are unavailable.', 'microscience-diagnostics'), '', ['response' => 503]);
        }

        $diagnosticsEndpoint = self::endpoint();
        $selectedTool = $_GET['diagnostics_tool'] ?? '';
        $diagnosticsTool = is_string($selectedTool) && isset(self::TOOLS[$selectedTool]) ? $selectedTool : '';
        $diagnosticsIpApiKey = (string) get_option(self::KEY_OPTION, '');
        $diagnosticsSite = hash('sha256', ABSPATH . ':' . get_current_blog_id());
        require __DIR__ . '/includes/application.php';
        exit;
    }
}

Microscience_Diagnostics_Plugin::boot();
