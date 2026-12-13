<?php
declare(strict_types=1);

/**
 * ITCS333 A6 — CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => !empty($_SERVER['HTTPS']),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function csrf_token(): string
{
    start_secure_session();
    if (empty($_SESSION['csrf']) || !is_string($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_validate(?string $token): bool
{
    start_secure_session();
    return isset($_SESSION['csrf'])
        && is_string($_SESSION['csrf'])
        && $token !== null
        && hash_equals($_SESSION['csrf'], $token);
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="'
        . htmlspecialchars(csrf_token(), ENT_QUOTES) . '">';
}

function csrf_require(): void
{
    $t = $_POST['csrf_token'] ?? null;
    if (!csrf_validate(is_string($t) ? $t : null)) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }
}
