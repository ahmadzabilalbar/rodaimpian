<?php
// Tetapkan kata laluan admin dari command line sahaja:
//   c:\xampp\php\php.exe set-password.php "kata-laluan-baharu"
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$pw = $argv[1] ?? '';
if (strlen($pw) < 8) {
    fwrite(STDERR, "Guna: php set-password.php \"kata laluan baharu\" (sekurang-kurangnya 8 aksara)\n");
    exit(1);
}

$dir = __DIR__ . '/data';
if (!is_dir($dir)) {
    mkdir($dir, 0775, true);
}
file_put_contents($dir . '/admin.json', json_encode(['hash' => password_hash($pw, PASSWORD_DEFAULT)]));
echo "Kata laluan admin telah dikemas kini.\n";
