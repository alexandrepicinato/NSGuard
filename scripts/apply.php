#!/usr/bin/env php
<?php
declare(strict_types=1);

require_once __DIR__ . '/../app/Core/Config.php';
require_once __DIR__ . '/../app/Core/Db.php';
require_once __DIR__ . '/../app/Core/Settings.php';
require_once __DIR__ . '/../app/Core/Security.php';

use App\Core\Config;
use App\Core\Db;
use App\Core\Settings;
use App\Core\Security;

Config::load(__DIR__ . '/../config/config.php');
$mode = $argv[1] ?? 'all';

function run_cmd(array $args, bool $ignore = false): string
{
    $cmd = implode(' ', array_map('escapeshellarg', $args)) . ' 2>&1';
    $out = [];
    $code = 0;
    exec($cmd, $out, $code);
    $txt = trim(implode("\n", $out));
    if ($code !== 0 && !$ignore) {
        throw new RuntimeException($cmd . ' => ' . $txt);
    }
    return $txt;
}

function has_rule(array $args): bool
{
    $cmd = implode(' ', array_map('escapeshellarg', $args)) . ' >/dev/null 2>&1';
    exec($cmd, $out, $code);
    return $code === 0;
}

function bind_service(): string
{
    exec("systemctl list-unit-files --all | awk '{print $1}'", $units);
    if (in_array('named.service', $units, true)) return 'named';
    if (in_array('bind9.service', $units, true)) return 'bind9';
    if (in_array('nsguard-bind.service', $units, true)) return 'nsguard-bind';
    return 'named';
}

function ensure_dir(string $dir): void
{
    if (!is_dir($dir)) mkdir($dir, 0775, true);
}

function rr_owner(string $name): string
{
    $name = trim($name);
    if ($name === '' || $name === '@') return '@';
    return rtrim($name, '.') . '.';
}

function rr_content(string $type, string $content): string
{
    $type = strtoupper($type);
    $content = trim($content);
    if ($type === 'TXT' && !(str_starts_with($content, '"') && str_ends_with($content, '"'))) {
        return '"' . str_replace('"', '\\"', $content) . '"';
    }
    return $content;
}

function apply_dns(): void
{
    $root = (string) Config::get('paths.bind_root', '/etc/bind/nsguard');
    $zonesDir = (string) Config::get('paths.bind_zones_dir', '/etc/bind/nsguard/zones');
    $rpz = (string) Config::get('paths.bind_rpz_zone', '/etc/bind/nsguard/rpz/db.rpz.nsguard');
    $bindConf = (string) Config::get('paths.bind_conf', '/etc/bind/nsguard/nsguard.conf');
    $zonesConf = (string) Config::get('paths.bind_zones_conf', '/etc/bind/nsguard/zones.conf');

    ensure_dir($root);
    ensure_dir($zonesDir);
    ensure_dir(dirname($rpz));

    $pdo = Db::pdo();
    $sink = Settings::get('sinkhole_ip', Settings::get('sinkhole_ipv4', '127.0.0.1'));
    if (!filter_var($sink, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        throw new RuntimeException('sinkhole_ip IPv4 inválido: ' . $sink);
    }

    $serial = date('YmdHi');

    $rpzLines = [
        '$TTL 60',
        '@ IN SOA localhost. admin.localhost. ( ' . $serial . ' 60 60 86400 60 )',
        '@ IN NS localhost.',
        'sinkhole IN A ' . $sink,
        '; Domínios bloqueados pelo NSGuard',
    ];

    foreach ($pdo->query('SELECT * FROM blocked_domains WHERE active=1 ORDER BY domain')->fetchAll() as $b) {
        $d = rtrim((string) $b['domain'], '.') . '.';
        if (($b['action'] ?? 'redirect') === 'nxdomain') {
            $rpzLines[] = $d . ' CNAME .';
            $rpzLines[] = '*.' . $d . ' CNAME .';
        } else {
            $rpzLines[] = $d . ' CNAME sinkhole.rpz.nsguard.';
            $rpzLines[] = '*.' . $d . ' CNAME sinkhole.rpz.nsguard.';
        }
    }

    file_put_contents($rpz, implode("\n", $rpzLines) . "\n");

    $zoneStanzas = [];
    foreach ($pdo->query('SELECT * FROM zones WHERE active=1 ORDER BY name')->fetchAll() as $z) {
        $zone = (string) $z['name'];
        $file = $zonesDir . '/db.' . $zone;
        $ttl = (int) $z['ttl'];
        $zoneLines = [
            '$TTL ' . $ttl,
            '@ IN SOA ns1.' . $zone . '. hostmaster.' . $zone . '. ( ' . $serial . ' 3600 900 1209600 300 )',
            '@ IN NS ns1.' . $zone . '.',
            'ns1 IN A ' . $sink,
        ];
        $stmt = $pdo->prepare('SELECT * FROM records WHERE zone_id=? AND active=1 ORDER BY type,name');
        $stmt->execute([$z['id']]);
        foreach ($stmt->fetchAll() as $r) {
            $zoneLines[] = rr_owner((string) $r['name']) . ' ' . (int) $r['ttl'] . ' IN ' . strtoupper((string) $r['type']) . ' ' . rr_content((string) $r['type'], (string) $r['content']);
        }
        file_put_contents($file, implode("\n", $zoneLines) . "\n");
        run_cmd(['named-checkzone', $zone, $file]);
        $zoneStanzas[] = 'zone "' . $zone . '" { type master; file "' . $file . '"; allow-transfer { none; }; };';
    }

    file_put_contents($zonesConf, implode("\n", $zoneStanzas) . "\n");
    file_put_contents($bindConf,
        "zone \"rpz.nsguard\" { type master; file \"$rpz\"; allow-query { none; }; };\n" .
        "include \"$zonesConf\";\n"
    );

    run_cmd(['named-checkzone', 'rpz.nsguard', $rpz]);
    run_cmd(['named-checkconf']);

    $svc = bind_service();
    run_cmd(['rndc', 'reload'], true);
    run_cmd(['systemctl', 'reload', $svc], true);
    run_cmd(['systemctl', 'restart', $svc], true);

    Settings::set('dns_last_apply', date('Y-m-d H:i:s'));
    Settings::set('dns_last_output', 'DNS/BIND aplicado em ' . date('Y-m-d H:i:s') . ' via ' . $svc);
}

function apply_firewall(): void
{
    $chain = 'NSGUARD_DNS';
    $policy = Settings::get('ns_access_policy', 'allow_all');
    if (!in_array($policy, ['allow_all', 'allowlist'], true)) $policy = 'allow_all';

    $rows = Db::pdo()->query('SELECT ip_cidr FROM allowed_ips WHERE active=1')->fetchAll();
    $v4 = [];
    $v6 = [];
    foreach ($rows as $r) {
        if (str_contains((string) $r['ip_cidr'], ':')) $v6[] = (string) $r['ip_cidr'];
        else $v4[] = (string) $r['ip_cidr'];
    }

    $apply = function (string $bin, array $allowed, string $loop) use ($chain, $policy): void {
        if (!is_file($bin)) return;
        run_cmd([$bin, '-N', $chain], true);
        run_cmd([$bin, '-F', $chain], true);
        if (!has_rule([$bin, '-C', 'INPUT', '-p', 'udp', '--dport', '53', '-j', $chain])) run_cmd([$bin, '-I', 'INPUT', '1', '-p', 'udp', '--dport', '53', '-j', $chain], true);
        if (!has_rule([$bin, '-C', 'INPUT', '-p', 'tcp', '--dport', '53', '-j', $chain])) run_cmd([$bin, '-I', 'INPUT', '1', '-p', 'tcp', '--dport', '53', '-j', $chain], true);
        run_cmd([$bin, '-A', $chain, '-i', 'lo', '-j', 'RETURN'], true);
        if ($policy === 'allow_all') {
            run_cmd([$bin, '-A', $chain, '-j', 'RETURN'], true);
            return;
        }
        run_cmd([$bin, '-A', $chain, '-s', $loop, '-j', 'RETURN'], true);
        foreach ($allowed as $cidr) run_cmd([$bin, '-A', $chain, '-s', $cidr, '-j', 'RETURN'], true);
        run_cmd([$bin, '-A', $chain, '-j', 'DROP'], true);
    };

    $apply('/usr/sbin/iptables', $v4, '127.0.0.1/32');
    $apply('/usr/sbin/ip6tables', $v6, '::1/128');
    run_cmd(['netfilter-persistent', 'save'], true);

    Settings::set('firewall_last_apply', date('Y-m-d H:i:s'));
    Settings::set('firewall_last_output', 'Firewall ' . $policy . ' aplicado em ' . date('Y-m-d H:i:s'));
}

try {
    if ($mode === 'dns' || $mode === 'all') apply_dns();
    if ($mode === 'firewall' || $mode === 'all') apply_firewall();
    echo "OK $mode\n";
} catch (Throwable $e) {
    fwrite(STDERR, $e->getMessage() . "\n");
    exit(1);
}
