<?php
require __DIR__ . '/../src/csrf.php';
require __DIR__ . '/../src/users.php';
start_secure_session();

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    $user = user_find($username);
    if ($user && password_verify($password, $user['password_hash'])) {
        session_regenerate_id(true);
        $_SESSION['user_id']  = $user['id'];
        $_SESSION['username'] = $user['username'];
        unset($_SESSION['csrf']);
        header('Location: dashboard.php');
        exit;
    }
    http_response_code(401);
    $error = 'Invalid username or password.';
}
?>
<!doctype html>
<html><body>
<h1>Login</h1>
<?php if ($error): ?><p><?= htmlspecialchars($error) ?></p><?php endif; ?>
<form method="post">
  <?= csrf_field() ?>
  <input name="username" required>
  <input name="password" type="password" required>
  <button>Login</button>
</form>
</body></html>
