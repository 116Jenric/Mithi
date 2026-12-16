<?php
declare(strict_types=1);

$host = 'gateway01.ap-southeast-1.prod.aws.tidbcloud.com';$port = 4000;
$db   = 'mithi_v2';
$user = '323ib8gqNPJCmo6.root';$pass = '3uhraqrsazLC4izh';

$dsn = "mysql:host={$host};port={$port};dbname={$db};charset=utf8mb4";

$options = [
    PDO::ATTR_ERRMODE                     => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE          => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES            => false,
    PDO::ATTR_TIMEOUT                     => 15,
    PDO::MYSQL_ATTR_SSL_CA                => __DIR__ . '/isrgrootx1.pem',
    PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
];

try {
    $pdo = new PDO($dsn,$user, $pass,$options);
} catch (PDOException $e) {
    die('Database connection failed: ' . htmlspecialchars($e->getMessage(), ENT_QUOTES, 'UTF-8'));
}