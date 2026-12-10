<?php
/* Soukromé úložiště pro aplikaci „Hledání práce“.
   Nahraj tento jediný soubor do prázdné složky na webhostingu (např. /hp-sync/).
   Heslo se nastaví z aplikace při prvním připojení. Data se ukládají do podsložky data/. */
declare(strict_types=1);
ini_set('display_errors', '0');

const ALLOWED_ORIGIN = 'https://vojtech-knize.github.io';
const MAX_BYTES      = 4000000;
const KEEP_REVS      = 40;   // posledních N uložených verzí
const KEEP_DAYS      = 90;   // denní zálohy
const GUARD          = "<?php exit; ?>\n";

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Vary: Origin');
if (($_SERVER['HTTP_ORIGIN'] ?? '') === ALLOWED_ORIGIN) {
    header('Access-Control-Allow-Origin: ' . ALLOWED_ORIGIN);
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type');
    header('Access-Control-Max-Age: 600');
}

function out(int $code, array $body): void {
    http_response_code($code);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function readGuarded(string $file): ?array {
    if (!is_file($file)) return null;
    $raw = file_get_contents($file);
    if ($raw === false || strncmp($raw, GUARD, strlen(GUARD)) !== 0) out(500, ['error' => 'corrupt']);
    $d = json_decode(substr($raw, strlen(GUARD)));
    if (!is_object($d)) out(500, ['error' => 'corrupt']);
    return (array)$d;
}
function writeGuarded(string $file, array $d): void {
    $json = json_encode($d, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $tmp  = $file . '.' . bin2hex(random_bytes(6)) . '.tmp.php';
    if ($json === false || file_put_contents($tmp, GUARD . $json) === false || !rename($tmp, $file)) {
        @unlink($tmp);
        out(500, ['error' => 'write']);
    }
}
function prune(string $pattern, int $keep): void {
    $f = glob($pattern) ?: [];
    natsort($f);
    $f = array_values($f);
    for ($i = 0; $i < count($f) - $keep; $i++) @unlink($f[$i]);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method === 'OPTIONS') { http_response_code(204); exit; }
if ($method !== 'POST') out(405, ['error' => 'method', 'app' => 'hledani-prace-sync']);

$raw = file_get_contents('php://input', false, null, 0, MAX_BYTES + 1);
if ($raw === false || strlen($raw) > MAX_BYTES) out(413, ['error' => 'too_big']);
$in = json_decode($raw);
if (!is_object($in)) out(400, ['error' => 'json']);
$action = (string)($in->action ?? '');
$pass   = (string)($in->pass ?? '');

$dir = __DIR__ . '/data';
if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) out(500, ['error' => 'write']);
if (!is_file("$dir/.htaccess")) @file_put_contents("$dir/.htaccess", "Require all denied\n");
if (!is_file("$dir/index.html")) @file_put_contents("$dir/index.html", '');

$lock = fopen("$dir/lock", 'c');
if (!$lock || !flock($lock, LOCK_EX)) out(500, ['error' => 'lock']);

$store = readGuarded("$dir/store.php");

if ($action === 'setup') {
    if ($store !== null) out(409, ['error' => 'exists']);
    if (strlen($pass) < 10) out(400, ['error' => 'short']);
    writeGuarded("$dir/store.php", ['hash' => password_hash($pass, PASSWORD_DEFAULT), 'rev' => 0, 'data' => null]);
    out(200, ['ok' => true, 'rev' => 0, 'data' => null]);
}
if ($store === null) out(404, ['error' => 'no_store']);

// ochrana proti hádání hesla: nejvýš 10 chybných pokusů za 15 minut
$fails = readGuarded("$dir/fails.php") ?? ['list' => []];
$list  = array_values(array_filter((array)$fails['list'], fn($t) => $t > time() - 900));
if (count($list) >= 10) out(429, ['error' => 'locked']);

// Schránka na research: samostatný klíč, který umí jen přidat text researche (ne číst data, ne mazat)
if ($action === 'inbox_put') {
    $tok = (string)($in->token ?? '');
    if (empty($store['inbox_hash']) || $tok === '' || !password_verify($tok, (string)$store['inbox_hash'])) {
        $list[] = time();
        writeGuarded("$dir/fails.php", ['list' => $list]);
        sleep(1);
        out(401, ['error' => 'auth']);
    }
    $add = $in->deep ?? null;
    if (!is_object($add) || count((array)$add) < 1 || count((array)$add) > 30) out(400, ['error' => 'data']);
    $rev = (int)$store['rev'];
    $data = $store['data'];
    if (!is_object($data)) { $data = new stdClass(); $data->items = new stdClass(); }
    $deep = (isset($data->deep) && is_object($data->deep)) ? $data->deep : new stdClass();
    foreach ($add as $k => $v) {
        $k = trim((string)$k);
        if ($k === '' || strlen($k) > 120 || !is_string($v) || strlen($v) > 20000) out(400, ['error' => 'data']);
        $deep->$k = $v;
    }
    $data->deep = $deep;
    if ($store['data'] !== null) writeGuarded("$dir/rev-$rev.php", $store);
    $store['rev'] = $rev + 1;
    $store['data'] = $data;
    writeGuarded("$dir/store.php", $store);
    prune("$dir/rev-*.php", KEEP_REVS);
    out(200, ['ok' => true, 'rev' => $rev + 1, 'saved' => count((array)$add)]);
}
if (!password_verify($pass, (string)$store['hash'])) {
    $list[] = time();
    writeGuarded("$dir/fails.php", ['list' => $list]);
    sleep(1);
    out(401, ['error' => 'auth']);
}

$rev = (int)$store['rev'];
if ($action === 'get') out(200, ['ok' => true, 'rev' => $rev, 'data' => $store['data']]);

if ($action === 'inbox_token') {
    $tok = bin2hex(random_bytes(20));
    $store['inbox_hash'] = password_hash($tok, PASSWORD_DEFAULT);
    writeGuarded("$dir/store.php", $store);
    out(200, ['ok' => true, 'token' => $tok]);
}
if ($action === 'inbox_off') {
    unset($store['inbox_hash']);
    writeGuarded("$dir/store.php", $store);
    out(200, ['ok' => true]);
}

if ($action === 'put') {
    if (!isset($in->data) || !is_object($in->data) || !isset($in->data->items)) out(400, ['error' => 'data']);
    if ((int)($in->baseRev ?? -1) !== $rev) out(409, ['error' => 'conflict', 'rev' => $rev]);
    if ($store['data'] !== null) {
        writeGuarded("$dir/rev-$rev.php", $store);
        $day = "$dir/day-" . date('Y-m-d') . '.php';
        if (!is_file($day)) writeGuarded($day, $store);
    }
    $store['rev']  = $rev + 1;
    $store['data'] = $in->data;
    writeGuarded("$dir/store.php", $store);
    prune("$dir/rev-*.php", KEEP_REVS);
    prune("$dir/day-*.php", KEEP_DAYS);
    out(200, ['ok' => true, 'rev' => $rev + 1]);
}
out(400, ['error' => 'action']);
