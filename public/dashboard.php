<?php
declare(strict_types=1);
// Protected dashboard: only logged-in users can see it.
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax']);
session_start();

if (!isset($_SESSION['user_id'])) {
    header('Location: login.php', true, 302);
    exit;
}

$username = $_SESSION['username'] ?? 'user';
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Dashboard</h1>
  <p>Welcome, <?= htmlspecialchars($username) ?>.</p>
  <p><a href="logout.php">Logout</a></p>
</body></html>
