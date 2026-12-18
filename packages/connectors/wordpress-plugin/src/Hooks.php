<?php

declare(strict_types=1);

namespace KeroGuard\WordPress;

/**
 * WordPress hooks integrating KeroGuard with Login, Comments, and Contact Form 7 (PHP 8.3+).
 *
 * - Uses `wp_remote_post()` with strict 1.5s timeout (`1500 ms`).
 * - Applies per-action `failOpen`/`failClosed` policy.
 * - Handles `allow`, `step_up`, `honeypot` (silent success/spam discard), and `deny`.
 * - Degrades cleanly if Contact Form 7 is not installed.
 */
final class Hooks
{
    public function __construct(
        private readonly Settings $settings,
    ) {}

    public function register(): void
    {
        if (!$this->settings->isConfigured()) {
            return;
        }

        $cfg = $this->settings->all();

        add_action('wp_enqueue_scripts', [$this, 'enqueueAssets']);
        add_action('login_enqueue_scripts', [$this, 'enqueueAssets']);

        if (!empty($cfg['protect_login'])) {
            add_action('login_form', [$this, 'renderLoginBridge']);
            add_filter('authenticate', [$this, 'verifyLogin'], 30, 1);
        }

        if (!empty($cfg['protect_comments'])) {
            add_action('comment_form_after_fields', [$this, 'renderCommentBridge']);
            add_action('comment_form_logged_in_after', [$this, 'renderCommentBridge']);
            add_filter('preprocess_comment', [$this, 'verifyComment'], 10, 1);
        }

        if (!empty($cfg['protect_cf7'])) {
            add_filter('wpcf7_form_elements', [$this, 'injectCf7Bridge'], 20, 1);
            add_filter('wpcf7_validate', [$this, 'verifyCf7'], 20, 2);
        }
    }

    public function enqueueAssets(): void
    {
        $cfg = $this->settings->all();
        $sdkUrl = (string) ($cfg['sdk_url'] ?? '');
        if ($sdkUrl === '') {
            return;
        }

        wp_register_script('keroguard-bootstrap', '', [], '0.1.0', true);
        wp_enqueue_script('keroguard-bootstrap');

        $inline = sprintf(
            'window.__KG_WP__=%s;',
            wp_json_encode([
                'hubUrl' => $this->settings->hubUrl(),
                'siteId' => $this->settings->siteId(),
                'sdkUrl' => $sdkUrl,
                'wasmUrl' => (string) ($cfg['wasm_url'] ?? ''),
            ]),
        );
        wp_add_inline_script('keroguard-bootstrap', $inline, 'before');
    }

    public function renderLoginBridge(): void
    {
        echo $this->renderInlineAttach('login', '#loginform');
    }

    public function renderCommentBridge(): void
    {
        echo $this->renderInlineAttach('comment', '#commentform');
    }

    public function injectCf7Bridge(string $elements): string
    {
        return $elements . $this->renderInlineAttach('contact', 'form.wpcf7-form');
    }

    /**
     * @param mixed $user
     * @return mixed
     */
    public function verifyLogin(mixed $user): mixed
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !isset($_POST['log'])) {
            return $user;
        }

        $res = $this->siteVerify('login');
        if ($res['verdict'] === 'allow') {
            return $user;
        }

        return new \WP_Error(
            'keroguard_denied',
            esc_html('No pudimos verificar tu inicio de sesión. Recarga la página e intenta de nuevo.'),
        );
    }

    /**
     * @param array<string, mixed> $commentData
     * @return array<string, mixed>
     */
    public function verifyComment(array $commentData): array
    {
        $res = $this->siteVerify('comment');
        if ($res['verdict'] === 'allow') {
            return $commentData;
        }

        if ($res['verdict'] === 'honeypot') {
            // Silent honeypot: route to spam without revealing detection to automated client
            add_filter('pre_comment_approved', static fn (): string => 'spam', 99);
            return $commentData;
        }

        wp_die(
            esc_html('No pudimos completar la verificación de seguridad de tu comentario.'),
            esc_html('Verificación KeroGuard'),
            ['response' => 403, 'back_link' => true],
        );
    }

    /**
     * @param object $result WPCF7_Validation instance
     * @param mixed $tag
     */
    public function verifyCf7(object $result, mixed $tag): object
    {
        $res = $this->siteVerify('contact');
        if ($res['verdict'] === 'allow' || $res['verdict'] === 'honeypot') {
            return $result;
        }

        if (method_exists($result, 'invalidate')) {
            $result->invalidate($tag, esc_html('No pudimos completar la verificación de seguridad. Intenta de nuevo.'));
        }
        return $result;
    }

    /**
     * @return array{valid: bool, verdict: string}
     */
    private function siteVerify(string $action): array
    {
        $token = isset($_POST['kg_token']) && is_string($_POST['kg_token'])
            ? sanitize_text_field(wp_unslash($_POST['kg_token']))
            : '';
        $formHash = isset($_POST['kg_form_hash']) && is_string($_POST['kg_form_hash'])
            ? sanitize_text_field(wp_unslash($_POST['kg_form_hash']))
            : null;
        $schemaHash = isset($_POST['kg_form_schema_hash']) && is_string($_POST['kg_form_schema_hash'])
            ? sanitize_text_field(wp_unslash($_POST['kg_form_schema_hash']))
            : null;

        if ($token === '') {
            return ['valid' => false, 'verdict' => 'deny'];
        }

        $origin = home_url();
        $parsed = wp_parse_url($origin);
        $expectedOrigin = is_array($parsed) && isset($parsed['scheme'], $parsed['host'])
            ? $parsed['scheme'] . '://' . $parsed['host'] . (isset($parsed['port']) ? ':' . (int) $parsed['port'] : '')
            : $origin;

        $response = wp_remote_post(
            $this->settings->hubUrl() . '/kg/siteverify',
            [
                'timeout' => 1.5,
                'headers' => [
                    'Content-Type' => 'application/json',
                    'Authorization' => 'Bearer ' . $this->settings->siteSecret(),
                ],
                'body' => (string) wp_json_encode([
                    'v' => 1,
                    'token' => $token,
                    'expectedAction' => $action,
                    'expectedOrigin' => $expectedOrigin,
                    'formHash' => $formHash !== '' ? $formHash : null,
                    'formSchemaHash' => $schemaHash !== '' ? $schemaHash : null,
                ]),
            ],
        );

        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            return [
                'valid' => false,
                'verdict' => $this->settings->isFailOpenFor($action) ? 'allow' : 'deny',
            ];
        }

        $decoded = json_decode((string) wp_remote_retrieve_body($response), true);
        if (!is_array($decoded) || ($decoded['valid'] ?? false) !== true) {
            return ['valid' => false, 'verdict' => 'deny'];
        }

        $verdict = is_string($decoded['verdict'] ?? null) ? $decoded['verdict'] : 'deny';
        return ['valid' => true, 'verdict' => $verdict];
    }

    private function renderInlineAttach(string $action, string $selector): string
    {
        $actionEsc = esc_js($action);
        $selectorEsc = esc_js($selector);
        return '<div class="kg-status" role="status" aria-live="polite"></div>'
            . '<script type="module">'
            . 'const c=window.__KG_WP__;if(c&&c.sdkUrl){import(c.sdkUrl).then((m)=>{'
            . 'const f=document.querySelector("' . $selectorEsc . '");if(!f)return;'
            . 'const h=m.init({hubUrl:c.hubUrl,wasmUrl:c.wasmUrl,siteId:c.siteId,action:"' . $actionEsc . '"});'
            . 'h.attachToForm(f);});}'
            . '</script>';
    }
}
