<?php
declare(strict_types=1);

require_once __DIR__ . '/../../app/Core/Config.php';
require_once __DIR__ . '/../../app/Core/Db.php';
require_once __DIR__ . '/../../app/Core/Security.php';
require_once __DIR__ . '/../../app/Core/Auth.php';

use App\Core\Config;
use App\Core\Db;
use App\Core\Security;
use App\Core\Auth;

Config::load(__DIR__ . '/../../config/config.php');
session_name((string) Config::get('security.session_name', 'NSGUARDSESSID'));
session_start();

$user = Auth::user();
if (!$user) {
    header('Location: /admin/?page=login');
    exit;
}

$error = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $current = (string) ($_POST['current_password'] ?? '');
    $new = (string) ($_POST['new_password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');

    $stmt = Db::pdo()->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $stmt->execute([(int) $user['id']]);
    $row = $stmt->fetch();
    $hash = (string) ($row['password_hash'] ?? '');

    if ($current === '' || $new === '' || $confirm === '') {
        $error = 'Preencha todos os campos.';
    } elseif (!password_verify($current, $hash)) {
        $error = 'Senha atual incorreta.';
    } elseif ($new !== $confirm) {
        $error = 'A confirmação não confere.';
    } elseif (strlen($new) < 8) {
        $error = 'A nova senha deve ter pelo menos 8 caracteres.';
    } else {
        $newHash = password_hash($new, PASSWORD_DEFAULT);
        $up = Db::pdo()->prepare('UPDATE users SET password_hash = ?, updated_at = datetime("now") WHERE id = ?');
        $up->execute([$newHash, (int) $user['id']]);
        $success = 'Senha alterada com sucesso.';
    }
}
?>
<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Alterar senha - NSGuard</title>
<link rel="stylesheet" href="/assets/app.css">
<style>.password-card{max-width:520px;margin:40px auto}.password-card label{margin:12px 0}.password-card .flash{margin:12px 0}</style>
</head>
<body>
<main class="main" style="margin-left:0">
<section class="panel password-card">
<h1>Alterar senha</h1>
<p>Usuário: <b><?= Security::e((string) $user['email']) ?></b></p>
<?php if ($error): ?><div class="flash error"><?= Security::e($error) ?></div><?php endif; ?>
<?php if ($success): ?><div class="flash ok"><?= Security::e($success) ?></div><?php endif; ?>
<form method="post">
<label>Senha atual<input type="password" name="current_password" required></label>
<label>Nova senha<input type="password" name="new_password" minlength="8" required></label>
<label>Confirmar nova senha<input type="password" name="confirm_password" minlength="8" required></label>
<button class="primary" type="submit">Salvar nova senha</button>
</form>
<p><a class="btn" href="/admin/">Voltar ao painel</a></p>
</section>
</main>
</body>
</html>
