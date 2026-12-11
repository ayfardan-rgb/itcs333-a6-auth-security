<?php
declare(strict_types=1);
// Registration page: validates input + CSRF, stores a HASHED password.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';

session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

$errors = [];
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // 1. CSRF check first: reject forged requests
    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        http_response_code(403);
        $errors[] = 'Invalid request (CSRF token missing or wrong). Please try again.';
    } else {
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        // 2. Field validation
        if (!preg_match('/^[A-Za-z0-9_]{3,50}$/', $username)) {
            $errors[] = 'Username must be 3-50 characters (letters, numbers, underscore).';
        }
        if (strlen($password) < 8) {
            $errors[] = 'Password must be at least 8 characters.';
        }

        // 3. Create the user (user_create() uses password_hash())
        if (empty($errors)) {
            if (user_create($username, $password)) {
                header('Location: login.php', true, 302);
                exit;
            }
            $errors[] = 'Username is already taken.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>

  <?php foreach ($errors as $error): ?>
    <p style="color:red"><?= htmlspecialchars($error) ?></p>
  <?php endforeach; ?>

  <form method="post" action="register.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" value="<?= htmlspecialchars($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p>Already have an account? <a href="login.php">Login</a></p>
</body></html>
