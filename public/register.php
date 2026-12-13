<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
start_secure_session();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || strlen($username) > 50 || $password === '') {
        $error = 'Username required (max 50) and password required.';
    } elseif (!user_create($username, $password)) {
        $error = 'Username already taken.';
    } else {
        header('Location: login.php', true, 302);
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== ''): ?><p><?= htmlspecialchars($error) ?></p><?php endif; ?>
  <form method="post" action="register.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
</body></html>
