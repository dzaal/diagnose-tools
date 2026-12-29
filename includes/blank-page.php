<?php
declare(strict_types=1);

defined('ABSPATH') || exit;

// Flatsome registers its mobile overlay in the footer even without a theme header.
remove_action('wp_footer', 'flatsome_mobile_menu', 7);
?>
<!doctype html>
<html <?php language_attributes(); ?>>
<head>
    <meta charset="<?php bloginfo('charset'); ?>">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <?php wp_head(); ?>
    <style>
        html, body.microscience-diagnostics-blank { background: transparent; }
        body.microscience-diagnostics-blank { padding: 0; margin: 0; }
        .microscience-diagnostics-content { width: min(100% - 24px, 1160px); margin: 24px auto; }
    </style>
</head>
<body <?php body_class('microscience-diagnostics-blank'); ?>>
<?php wp_body_open(); ?>
<main class="microscience-diagnostics-content">
    <?php
    while (have_posts()) {
        the_post();
        the_content();
    }
    ?>
</main>
<?php wp_footer(); ?>
</body>
</html>
