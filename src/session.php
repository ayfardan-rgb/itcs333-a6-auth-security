<?php
declare(strict_types=1);

/**
 * Starts the session with hardened cookie settings.
 * - httponly: JavaScript cannot read the session cookie (helps against XSS)
 * - samesite=Lax: cookie is not sent on cross-site POSTs (helps against CSRF)
 * - use_strict_mode: PHP rejects session ids it did not create (helps against fixation)
 */
function secure_session_start(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    ini_set('session.use_strict_mode', '1');
    session_set_cookie_params([
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}
