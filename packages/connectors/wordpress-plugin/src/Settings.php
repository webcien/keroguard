<?php

declare(strict_types=1);

namespace KeroGuard\WordPress;

/**
 * WordPress settings manager (PHP 8.3+ compatible).
 *
 * Security rules per `.agents/rules/connectors-php83.md`:
 * - Uses `manage_options` capability, WP nonces, `sanitize_text_field`, `esc_attr`, `esc_html`.
 * - Supports `KEROGUARD_SITE_SECRET` constant in `wp-config.php`.
 * - NEVER outputs `site_secret` to frontend HTML or JavaScript.
 */
final class Settings
{
    public const OPTION_NAME = 'keroguard_settings';

    public function register(): void
    {
        add_action('admin_menu', [$this, 'addMenuPage']);
        add_action('admin_init', [$this, 'registerSettings']);
    }

    public function addMenuPage(): void
    {
        add_options_page(
            'KeroGuard',
            'KeroGuard',
            'manage_options',
            'keroguard-settings',
            [$this, 'renderPage'],
        );
    }

    public function registerSettings(): void
    {
        register_setting(
            'keroguard_settings_group',
            self::OPTION_NAME,
            ['sanitize_callback' => [$this, 'sanitize']],
        );
    }

    /**
     * @param mixed $input
     * @return array<string, mixed>
     */
    public function sanitize(mixed $input): array
    {
        if (!is_array($input)) {
            return $this->defaults();
        }

        $current = $this->all();
        $secretInput = isset($input['site_secret']) && is_string($input['site_secret'])
            ? trim(sanitize_text_field($input['site_secret']))
            : '';

        return [
            'hub_url' => esc_url_raw((string) ($input['hub_url'] ?? '')),
            'site_id' => sanitize_text_field((string) ($input['site_id'] ?? '')),
            'site_secret' => $secretInput !== '' ? $secretInput : (string) ($current['site_secret'] ?? ''),
            'sdk_url' => esc_url_raw((string) ($input['sdk_url'] ?? '')),
            'wasm_url' => esc_url_raw((string) ($input['wasm_url'] ?? '')),
            'protect_login' => !empty($input['protect_login']),
            'protect_comments' => !empty($input['protect_comments']),
            'protect_cf7' => !empty($input['protect_cf7']),
            'fail_open_comments' => !empty($input['fail_open_comments']),
            'fail_open_cf7' => !empty($input['fail_open_cf7']),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function defaults(): array
    {
        return [
            'hub_url' => '',
            'site_id' => '',
            'site_secret' => '',
            'sdk_url' => '',
            'wasm_url' => '',
            'protect_login' => true,
            'protect_comments' => true,
            'protect_cf7' => true,
            'fail_open_comments' => true,
            'fail_open_cf7' => true,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function all(): array
    {
        $saved = get_option(self::OPTION_NAME, []);
        if (!is_array($saved)) {
            $saved = [];
        }
        return array_merge($this->defaults(), $saved);
    }

    public function hubUrl(): string
    {
        return rtrim((string) $this->all()['hub_url'], '/');
    }

    public function siteId(): string
    {
        return (string) $this->all()['site_id'];
    }

    public function siteSecret(): string
    {
        if (defined('KEROGUARD_SITE_SECRET') && is_string(constant('KEROGUARD_SITE_SECRET'))) {
            return (string) constant('KEROGUARD_SITE_SECRET');
        }
        return (string) $this->all()['site_secret'];
    }

    public function isFailOpenFor(string $action): bool
    {
        $cfg = $this->all();
        // Critical actions (login) are ALWAYS fail-closed by default
        return match ($action) {
            'comment' => !empty($cfg['fail_open_comments']),
            'contact' => !empty($cfg['fail_open_cf7']),
            default => false,
        };
    }

    public function isConfigured(): bool
    {
        return $this->hubUrl() !== '' && $this->siteId() !== '' && $this->siteSecret() !== '';
    }

    public function renderPage(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $cfg = $this->all();
        $hasConstSecret = defined('KEROGUARD_SITE_SECRET');
        ?>
        <div class="wrap">
            <h1><?php echo esc_html('KeroGuard — Configuración'); ?></h1>
            <form method="post" action="options.php">
                <?php settings_fields('keroguard_settings_group'); ?>
                <table class="form-table" role="presentation">
                    <tr>
                        <th scope="row"><label for="kg_hub_url"><?php echo esc_html('URL del Hub KeroGuard'); ?></label></th>
                        <td><input id="kg_hub_url" name="<?php echo esc_attr(self::OPTION_NAME); ?>[hub_url]" type="url" class="regular-text" value="<?php echo esc_attr((string) $cfg['hub_url']); ?>" /></td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="kg_site_id"><?php echo esc_html('Site ID'); ?></label></th>
                        <td><input id="kg_site_id" name="<?php echo esc_attr(self::OPTION_NAME); ?>[site_id]" type="text" class="regular-text" value="<?php echo esc_attr((string) $cfg['site_id']); ?>" /></td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="kg_site_secret"><?php echo esc_html('Site Secret'); ?></label></th>
                        <td>
                            <?php if ($hasConstSecret) : ?>
                                <p class="description"><?php echo esc_html('Configurado de forma segura mediante la constante KEROGUARD_SITE_SECRET en wp-config.php.'); ?></p>
                            <?php else : ?>
                                <input id="kg_site_secret" name="<?php echo esc_attr(self::OPTION_NAME); ?>[site_secret]" type="password" class="regular-text" value="" placeholder="<?php echo esc_attr($cfg['site_secret'] !== '' ? '•••••••• (guardado)' : ''); ?>" autocomplete="new-password" />
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="kg_sdk_url"><?php echo esc_html('URL del SDK (sdk.<hash>.js)'); ?></label></th>
                        <td><input id="kg_sdk_url" name="<?php echo esc_attr(self::OPTION_NAME); ?>[sdk_url]" type="url" class="regular-text" value="<?php echo esc_attr((string) $cfg['sdk_url']); ?>" /></td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="kg_wasm_url"><?php echo esc_html('URL del WASM (core.<hash>.wasm)'); ?></label></th>
                        <td><input id="kg_wasm_url" name="<?php echo esc_attr(self::OPTION_NAME); ?>[wasm_url]" type="url" class="regular-text" value="<?php echo esc_attr((string) $cfg['wasm_url']); ?>" /></td>
                    </tr>
                </table>
                <?php submit_button(); ?>
            </form>
        </div>
        <?php
    }
}
