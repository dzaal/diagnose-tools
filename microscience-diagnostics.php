<?php
/**
 * Plugin Name: Microscience Diagnostics
 * Plugin URI: https://github.com/dzaal/diagnose-tools/tree/wordpress-plugin
 * Description: DNS, IP lookup, WHOIS, SSL/TLS, DMARC, SMTP and page diagnostics from your WordPress server.
 * Version: 1.0.0
 * Requires PHP: 8.2
 * Author: Microscience
 * Author URI: https://microscience.nl/
 * Text Domain: microscience-diagnostics
 */

defined('ABSPATH') || exit;

final class Microscience_Diagnostics_Plugin
{
    private const QUERY = 'microscience_diagnostics';
    private const OPTION = 'microscience_diagnostics_public';

    public static function boot(): void
    {
        add_action('admin_menu', [self::class, 'menu']);
        add_action('admin_init', [self::class, 'settings']);
        add_action('parse_request', [self::class, 'serve'], 0);
        add_shortcode('microscience_diagnostics', [self::class, 'shortcode']);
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
                        <?php esc_html_e('Allow visitors to run diagnostics and open shared reports', 'microscience-diagnostics'); ?>
                    </label>
                </p>
                <p><?php esc_html_e('Use the shortcode on a page to embed the public console.', 'microscience-diagnostics'); ?> <code>[microscience_diagnostics]</code></p>
                <?php submit_button(__('Save access settings', 'microscience-diagnostics'), 'secondary', 'submit', false); ?>
            </form>
            <?php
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

    public static function shortcode(): string
    {
        if ((!self::publicAccess() && !current_user_can('manage_options')) || self::missingExtensions()) {
            return '';
        }
        return self::console();
    }

    private static function console(): string
    {
        wp_enqueue_script(
            'microscience-diagnostics-frame',
            plugins_url('assets/frame.js', __FILE__),
            [],
            '1.0.0',
            true
        );
        $url = esc_url(self::endpoint());
        return sprintf(
            '<div class="microscience-diagnostics-console"><p><a href="%1$s" target="_blank" rel="noopener">%2$s</a></p><iframe class="microscience-diagnostics-frame" title="%3$s" src="%1$s" referrerpolicy="no-referrer" allow="clipboard-write" width="100%%" height="780" style="display:block;width:100%%;border:0;border-radius:20px"></iframe></div>',
            $url,
            esc_html__('Open diagnostics in a new tab', 'microscience-diagnostics'),
            esc_attr__('Microscience Diagnostics console', 'microscience-diagnostics')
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
        $diagnosticsSite = hash('sha256', ABSPATH . ':' . get_current_blog_id());
        require __DIR__ . '/includes/application.php';
        exit;
    }
}

Microscience_Diagnostics_Plugin::boot();
