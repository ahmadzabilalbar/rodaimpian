<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
date_default_timezone_set('Asia/Kuala_Lumpur');

const MAX_NAMES = 200; // roda nombor sehingga 200
const MAX_NAME_LEN = 60;
const DATA_DIR   = __DIR__ . '/data';
const DATA_FILE  = DATA_DIR . '/records.json';
const ADMIN_FILE = DATA_DIR . '/admin.json';
const STAFF_CSV  = __DIR__ . '/../uumit-staff-directory/portal_staff.csv';
const UIS_UNIT   = 'University Information System (UIS)';

function respond(int $code, array $body): void
{
    http_response_code($code);
    echo json_encode($body, JSON_UNESCAPED_UNICODE);
    exit;
}

/** State as sent to the browser: the activity log stays on the server. */
function publicState(array $state, bool $isAdmin): array
{
    unset($state['log']);
    $state['isAdmin'] = $isAdmin;
    return $state;
}

/** Staf aktif dalam unit UIS, mengikut susunan direktori. */
function uisStaffNames(): array
{
    $f = is_readable(STAFF_CSV) ? fopen(STAFF_CSV, 'r') : false;
    if ($f === false) {
        respond(500, ['error' => 'Fail CSV direktori staf tidak dapat dibaca.']);
    }
    $header = fgetcsv($f);
    $names  = [];
    while (($row = fgetcsv($f)) !== false) {
        if (count($row) !== count($header)) {
            continue;
        }
        $r = array_combine($header, $row);
        if ($r['unit'] === UIS_UNIT && $r['status'] === 'Active' && trim($r['name']) !== '') {
            $names[] = trim($r['name']);
        }
    }
    fclose($f);

    $short  = array_map('shortName', $names);
    $counts = array_count_values(array_map('mb_strtolower', $short));
    foreach ($short as $i => $s) {
        if ($counts[mb_strtolower($s)] > 1) {
            $short[$i] = $names[$i]; // dua orang jadi nama pendek yang sama: kekalkan nama penuh
        }
    }
    return array_slice($short, 0, MAX_NAMES);
}

/** "Mohd Radzi Bin Awang @ Othman" -> "Mohd Radzi": buang bin/binti dan seterusnya. */
function shortName(string $name): string
{
    $parts = preg_split('/\s+(?:bin|binti|bt\.?|b\.)\s+/iu', $name, 2);
    $first = trim($parts[0]);
    return $first !== '' ? $first : $name;
}

/** Tambah catatan bertarikh dan bermasa ke log aktiviti. */
function logEvent(array &$state, string $event, string $detail): void
{
    $state['log'][] = ['at' => date('c'), 'event' => $event, 'detail' => $detail];
}

/* ---------- Sesi admin ---------- */
// Own session folder + 12-hour lifetime, so the admin isn't logged out mid-event
// (PHP's default is 24 minutes in C:\xampp\tmp, which other apps' cleanup can also wipe).
const SESSION_DIR   = DATA_DIR . '/sessions';
const SESSION_TTL   = 43200;
const ATTEMPTS_FILE = DATA_DIR . '/login_attempts.json';
const MAX_FAILS     = 5;
const LOCK_SECS     = 600;

if (!is_dir(SESSION_DIR)) {
    @mkdir(SESSION_DIR, 0775, true);
}
session_save_path(SESSION_DIR);
ini_set('session.gc_maxlifetime', (string) SESSION_TTL);
session_name('rodaimpian');
session_set_cookie_params(['lifetime' => SESSION_TTL, 'httponly' => true, 'samesite' => 'Strict']);
session_start();
$isAdmin = !empty($_SESSION['admin']);

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$in = [];
if ($method === 'POST') {
    $in = json_decode((string) file_get_contents('php://input'), true);
    if (!is_array($in) || !isset($in['action'])) {
        respond(400, ['error' => 'Permintaan tidak sah.']);
    }
}

if (($in['action'] ?? '') === 'login') {
    $admin = is_readable(ADMIN_FILE) ? json_decode((string) file_get_contents(ADMIN_FILE), true) : null;
    if (empty($admin['hash'])) {
        respond(500, ['error' => 'Kata laluan admin belum ditetapkan. Jalankan: php set-password.php']);
    }
    // Lock an IP out for 10 minutes after 5 wrong passwords.
    $ip  = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $now = time();
    $af  = fopen(ATTEMPTS_FILE, 'c+');
    flock($af, LOCK_EX);
    $attempts = json_decode((string) stream_get_contents($af), true) ?: [];
    foreach ($attempts as $k => $a) {
        if ($now - $a['last'] > LOCK_SECS) {
            unset($attempts[$k]);
        }
    }
    $mine = $attempts[$ip] ?? ['fails' => 0, 'last' => 0];
    if ($mine['fails'] >= MAX_FAILS) {
        fclose($af);
        $mins = (int) ceil((LOCK_SECS - ($now - $mine['last'])) / 60);
        respond(429, ['error' => "Terlalu banyak cubaan salah. Cuba lagi dalam $mins minit."]);
    }

    $ok = password_verify((string) ($in['password'] ?? ''), $admin['hash']);
    if ($ok) {
        unset($attempts[$ip]);
    } else {
        $mine = ['fails' => $mine['fails'] + 1, 'last' => $now];
        $attempts[$ip] = $mine;
    }
    ftruncate($af, 0);
    rewind($af);
    fwrite($af, json_encode($attempts));
    fclose($af);

    if (!$ok) {
        sleep(1); // perlahankan cubaan meneka
        $left = MAX_FAILS - $mine['fails'];
        respond(401, ['error' => $left > 0
            ? "Kata laluan salah. Baki cubaan: $left."
            : 'Kata laluan salah. Log masuk dikunci selama 10 minit.']);
    }
    session_regenerate_id(true);
    $_SESSION['admin'] = true;
    respond(200, ['ok' => true]);
}

if (($in['action'] ?? '') === 'logout') {
    $_SESSION = [];
    session_destroy();
    respond(200, ['ok' => true]);
}

session_write_close(); // jangan kunci sesi semasa membaca/menulis rekod

/* ---------- Data ---------- */
if (!is_dir(DATA_DIR) && !mkdir(DATA_DIR, 0775, true)) {
    respond(500, ['error' => 'Folder data tidak dapat dicipta.']);
}

$fh = fopen(DATA_FILE, 'c+');
if ($fh === false) {
    respond(500, ['error' => 'Fail rekod tidak dapat dibuka.']);
}

// Kunci eksklusif untuk tulis supaya dua putaran serentak tidak saling menimpa.
flock($fh, $method === 'GET' ? LOCK_SH : LOCK_EX);

$state = json_decode((string) stream_get_contents($fh), true);
if (!is_array($state)) {
    $state = [];
}
$state += [
    'names'       => array_fill(0, MAX_NAMES, ''),
    'records'     => [],
    'unique'      => true,
    'log'         => [],
    'colourCount' => 24,
    'wheelType'   => 'colour', // 'colour', 'month', 'number' atau 'name'
    'lockedMonths' => [],      // roda bulan: bulan yang tidak dimasukkan dalam putaran
    'eventMode'   => false,
    'shuffles'    => 0,
];
const MAX_SHUFFLES = 3;

if ($method === 'GET' && ($_GET['source'] ?? '') === 'uis') {
    respond(200, ['names' => uisStaffNames()]);
}

if ($method === 'GET') {
    respond(200, publicState($state, $isAdmin));
}

if ($method !== 'POST') {
    respond(405, ['error' => 'Kaedah tidak dibenarkan.']);
}

// Mod acara: hanya admin boleh menetapkan dan memutar. Menukar mod sentiasa untuk admin sahaja.
if (!$isAdmin && ($state['eventMode'] || $in['action'] === 'set_event_mode')) {
    respond(403, ['error' => 'Hanya admin dibenarkan membuat perubahan semasa mod acara.']);
}

const WHEEL_TYPES  = ['colour' => 'Warna', 'month' => 'Bulan', 'number' => 'Nombor', 'name' => 'Nama'];
const WHEEL_LIMITS = ['colour' => 24, 'month' => 12, 'number' => 200, 'name' => 200];
// Roda nombor dan roda nama ialah cabutan: petak ke-N milik nama ke-N dalam senarai.
$isDraw   = in_array($state['wheelType'], ['number', 'name'], true);
$noun     = strtolower(WHEEL_TYPES[$state['wheelType']] ?? 'Warna');
$maxCount = WHEEL_LIMITS[$state['wheelType']] ?? 24;
const MONTH_NAMES = ['Januari', 'Februari', 'Mac', 'April', 'Mei', 'Jun', 'Julai', 'Ogos', 'September', 'Oktober', 'November', 'Disember'];

switch ($in['action']) {
    case 'set_type':
        $type = isset(WHEEL_TYPES[$in['type'] ?? '']) ? $in['type'] : 'colour';
        if ($type === $state['wheelType']) {
            break;
        }
        if ($state['records']) {
            respond(409, ['error' => 'Padam semua rekod dahulu sebelum menukar jenis roda.']);
        }
        $filled = count(array_filter($state['names'], static fn ($n) => $n !== ''));
        $limit = $type === 'month' ? 12 - count($state['lockedMonths']) : WHEEL_LIMITS[$type];
        if ($filled > $limit) {
            $w = strtolower(WHEEL_TYPES[$type]);
            respond(422, ['error' => "Roda $w hanya ada $limit $w, tetapi ada $filled nama. Kurangkan nama kepada $limit atau kurang dahulu."]);
        }
        $state['wheelType'] = $type;
        $state['colourCount'] = min($state['colourCount'], $limit);
        logEvent($state, 'Tetapan diubah', 'Jenis roda: ' . WHEEL_TYPES[$type]);
        break;

    case 'set_locked':
        $want   = is_array($in['months'] ?? null) ? $in['months'] : [];
        $locked = array_values(array_filter(MONTH_NAMES, static fn ($m) => in_array($m, $want, true)));
        $open   = 12 - count($locked);
        if ($open < 2) {
            respond(422, ['error' => 'Sekurang-kurangnya 2 bulan mesti dibuka.']);
        }
        foreach ($state['records'] as $r) {
            if (in_array($r['colour'], $locked, true)) {
                respond(409, ['error' => "{$r['colour']} sudah diambil oleh {$r['name']}: tidak boleh dikunci."]);
            }
        }
        $filled = count(array_filter($state['names'], static fn ($n) => $n !== ''));
        if ($filled > $open) {
            respond(422, ['error' => "Ada $filled nama, tetapi hanya $open bulan dibuka. Kurangkan nama dahulu."]);
        }
        $state['lockedMonths'] = $locked;
        logEvent($state, 'Tetapan diubah', 'Bulan dikunci: ' . ($locked ? implode(', ', $locked) : 'tiada'));
        break;

    case 'set_event_mode':
        $on = (bool) ($in['on'] ?? false);
        $state['eventMode'] = $on;
        $detail = $on ? 'Mod acara HIDUP' : 'Mod acara MATI (mod ujian)';
        if ($on && !empty($in['clearRecords']) && $state['records']) {
            $detail .= ', ' . count($state['records']) . ' rekod ujian dipadam';
            $state['records'] = [];
            $state['shuffles'] = 0;
        }
        logEvent($state, 'Mod diubah', $detail);
        break;

    case 'save_names':
        $names = is_array($in['names'] ?? null) ? array_slice($in['names'], 0, MAX_NAMES) : [];
        $clean = [];
        $seen  = [];
        foreach ($names as $n) {
            $n = trim((string) preg_replace('/\s+/u', ' ', mb_substr((string) $n, 0, MAX_NAME_LEN)));
            if ($n !== '') {
                $key = mb_strtolower($n);
                if (isset($seen[$key])) {
                    respond(422, ['error' => "Nama \"$n\" dimasukkan lebih daripada sekali."]);
                }
                $seen[$key] = true;
            }
            $clean[] = $n;
        }
        $state['names'] = array_pad($clean, MAX_NAMES, '');
        $source = ($in['source'] ?? '') === 'uis' ? ' (dimuat dari direktori staf UIS)' : '';
        logEvent($state, 'Nama disimpan', count($seen) . ' nama' . $source);
        break;

    case 'shuffle':
        if ($isDraw && $state['records']) {
            respond(409, ['error' => 'Cabutan sudah bermula: padam rekod dahulu sebelum merawak nama.']);
        }
        if ($state['shuffles'] >= MAX_SHUFFLES) {
            respond(409, ['error' => 'Susunan nama sudah dirawak ' . MAX_SHUFFLES . ' kali (had maksimum).']);
        }
        $filled = array_values(array_filter($state['names'], static fn ($n) => $n !== ''));
        if (count($filled) < 2) {
            respond(422, ['error' => 'Sekurang-kurangnya 2 nama diperlukan.']);
        }
        for ($i = count($filled) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            [$filled[$i], $filled[$j]] = [$filled[$j], $filled[$i]];
        }
        $state['names'] = array_pad($filled, MAX_NAMES, '');
        $state['shuffles']++;
        logEvent($state, 'Rawak nama', "Kali ke-{$state['shuffles']}: " . implode(', ', $filled));
        break;

    case 'set_unique':
        $state['unique'] = (bool) ($in['unique'] ?? true);
        logEvent($state, 'Tetapan diubah', "Setiap $noun sekali sahaja: " . ($state['unique'] ? 'HIDUP' : 'MATI'));
        break;

    case 'set_count':
        $count = (int) ($in['count'] ?? 24);
        if ($count < 2 || $count > $maxCount) {
            respond(422, ['error' => "Bilangan $noun mesti antara 2 dan $maxCount."]);
        }
        $state['colourCount'] = $count;
        logEvent($state, 'Tetapan diubah', "Bilangan $noun: $count");
        break;

    case 'add_record':
        $name   = trim((string) ($in['name'] ?? ''));
        $colour = trim((string) ($in['colour'] ?? ''));
        $hex    = strtoupper(trim((string) ($in['hex'] ?? '')));

        if ($name === '' || !in_array($name, $state['names'], true)) {
            respond(422, ['error' => 'Nama itu tiada dalam senarai.']);
        }
        if ($colour === '' || mb_strlen($colour) > 30 || !preg_match('/^#[0-9A-F]{6}$/', $hex)) {
            respond(422, ['error' => "Pilihan $noun tidak sah."]);
        }
        if ($state['wheelType'] === 'month' && in_array($colour, $state['lockedMonths'], true)) {
            respond(409, ['error' => "$colour dikunci dan tidak termasuk dalam putaran."]);
        }
        // Roda nombor/nama: petak N milik nama ke-N dalam senarai.
        if ($isDraw
            && $colour !== (string) (array_search($name, $state['names'], true) + 1)) {
            respond(422, ['error' => "Petak $colour bukan milik $name."]);
        }
        foreach ($state['records'] as $r) {
            if ($r['name'] === $name) {
                respond(409, ['error' => "$name sudah mendapat $noun ({$r['colour']})."]);
            }
            if ($state['unique'] && $r['hex'] === $hex) {
                respond(409, ['error' => "$colour sudah diambil oleh {$r['name']}."]);
            }
        }
        $state['records'][] = [
            'id'     => bin2hex(random_bytes(6)),
            'name'   => $name,
            'colour' => $colour,
            'hex'    => $hex,
            'at'     => date('c'),
        ];
        logEvent($state, 'Putaran', "$name mendapat $colour ($hex)" . ($isAdmin ? ' [admin]' : ''));
        break;

    case 'delete_record':
        $id = (string) ($in['id'] ?? '');
        foreach ($state['records'] as $r) {
            if ($r['id'] === $id) {
                logEvent($state, 'Batal', "{$r['colour']} milik {$r['name']} dibuang");
            }
        }
        $state['records'] = array_values(array_filter(
            $state['records'],
            static fn ($r) => $r['id'] !== $id
        ));
        break;

    case 'reset':
        logEvent($state, 'Padam semua', count($state['records']) . ' rekod dipadam');
        $state['records'] = [];
        $state['shuffles'] = 0;
        break;

    default:
        respond(400, ['error' => 'Tindakan tidak dikenali.']);
}

ftruncate($fh, 0);
rewind($fh);
fwrite($fh, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
fflush($fh);

respond(200, publicState($state, $isAdmin));
