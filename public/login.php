<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
require_once __DIR__ . '/../src/session.php';

secure_session_start();

if (isset($_SESSION['user_id'])) {
    header('Location: dashboard.php', true, 302);
    exit;
}

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        $error = 'Invalid request (CSRF token missing or wrong). Please try again.';
    } else {
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';
        $user = user_find($username);

        if ($user !== null && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);

            $_SESSION['user_id'] = (int) $user['id'];
            $_SESSION['username'] = $user['username'];
            unset($_SESSION['csrf_token']);

            header('Location: dashboard.php', true, 302);
            exit;
        }

        http_response_code(401);
        $error = 'Invalid username or password.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>

  <?php if ($error !== ''): ?>
    <p style="color:red"><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>

  <form method="post" action="login.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" value="<?= htmlspecialchars($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p>No account yet? <a href="register.php">Register</a></p>
</body></html>
