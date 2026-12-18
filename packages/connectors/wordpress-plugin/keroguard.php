<?php
/**
 * Plugin Name: KeroGuard Anti-Bot Protection
 * Plugin URI:  https://github.com/webcien/keroguard
 * Description: Autoalojado y accesible (WCAG 2.2 AA). Protege Login, Comentarios y Contact Form 7 mediante el Hub KeroGuard.
 * Version:     1.0.0
 * Requires PHP: 8.3
 * License:     MIT
 * Text Domain: keroguard
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/src/Settings.php';
require_once __DIR__ . '/src/Hooks.php';

add_action('plugins_loaded', static function (): void {
    $settings = new KeroGuard\WordPress\Settings();
    $settings->register();

    $hooks = new KeroGuard\WordPress\Hooks($settings);
    $hooks->register();
});
