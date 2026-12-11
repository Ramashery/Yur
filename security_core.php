<?php
// security_core.php — Ядро безопасности (WAF, Anti-DDoS, Anti-Backdoor, VPN-детектор, IP-блокировки, восстановление паролей, SMTP и мастер-ключ) и складского/финансового учёта AliCMS v5.8.3

if (!defined('ALICMS_CORE_LOADED')) {
    define('ALICMS_CORE_LOADED', true);
}

/**
 * Автоматическая миграция таблиц ядра безопасности и складского/финансового учёта
 * (обеспечивает полную совместимость при обновлении с предыдущих версий без потери данных)
 */
function alicmsEnsureCoreSchema(PDO $pdo): void {
    static $migrated = false;
    if ($migrated) return;
    $migrated = true;

    try {
        // 1. Журнал всех входящих соединений и событий WAF/DDoS/VPN
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS security_logs (
                id BIGINT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45) NOT NULL,
                country_code VARCHAR(10) DEFAULT '',
                is_vpn TINYINT(1) DEFAULT 0,
                vpn_reason VARCHAR(190) DEFAULT '',
                request_method VARCHAR(12) DEFAULT 'GET',
                request_uri VARCHAR(500) DEFAULT '/',
                user_agent VARCHAR(350) DEFAULT '',
                threat_type VARCHAR(64) DEFAULT 'clean',
                threat_score TINYINT DEFAULT 0,
                action_taken ENUM('allowed','throttled','blocked') DEFAULT 'allowed',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_ip_time (ip_address, created_at),
                INDEX idx_threat (threat_type),
                INDEX idx_vpn (is_vpn)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");

        // 2. Индивидуальные блокировки IP-адресов
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45) NOT NULL UNIQUE,
                reason VARCHAR(255) DEFAULT 'Заблокировано администратором',
                blocked_by VARCHAR(120) DEFAULT 'admin',
                expires_at DATETIME DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");

        // 3. Добавляем поле stock_qty (остаток в наличии) в products, если его ещё нет
        $colsProd = $pdo->query("SHOW COLUMNS FROM products")->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array('stock_qty', $colsProd, true)) {
            $pdo->exec("ALTER TABLE products ADD COLUMN stock_qty INT NOT NULL DEFAULT 25 AFTER price");
        }

        // 3.0 Мультиязычные колонки названий товаров для SQL-пагинации без N+1 запросов к API
        $langCols = ['title_ru', 'title_en', 'title_ka', 'title_uk'];
        $addedLangCols = false;
        foreach ($langCols as $lc) {
            if (!in_array($lc, $colsProd, true)) {
                $pdo->exec("ALTER TABLE products ADD COLUMN {$lc} VARCHAR(255) NOT NULL DEFAULT '' AFTER title");
                $addedLangCols = true;
            }
        }
        if ($addedLangCols) {
            $pdo->exec("UPDATE products SET
                title_ru = IF(title_ru = '', title, title_ru),
                title_en = IF(title_en = '', title, title_en),
                title_ka = IF(title_ka = '', title, title_ka),
                title_uk = IF(title_uk = '', title, title_uk)");
        }

        // 3.1 Добавляем поле col_width (ширина 0..12 колонок) в page_blocks для равномерного размещения блоков на листе сайта
        $colsPb = $pdo->query("SHOW COLUMNS FROM page_blocks")->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array('col_width', $colsPb, true)) {
            $pdo->exec("ALTER TABLE page_blocks ADD COLUMN col_width TINYINT NOT NULL DEFAULT 12 AFTER block_type");
        }

        // 3.2 Расширяем ENUM block_type в page_blocks блоками 'category_menu' (боковое меню категорий) и 'product_sort' (сортировка товаров)
        $pbTypeCol = $pdo->query("SHOW COLUMNS FROM page_blocks LIKE 'block_type'")->fetch(PDO::FETCH_ASSOC);
        if ($pbTypeCol && (strpos($pbTypeCol['Type'], 'category_menu') === false || strpos($pbTypeCol['Type'], 'product_sort') === false)) {
            $pdo->exec("ALTER TABLE page_blocks MODIFY COLUMN block_type ENUM('hero_banner','category_slider','category_menu','product_sort','search_bar','product_grid','rich_text','promo_cards','payment_info') NOT NULL");
        }

        // 3.3 Добавляем колонку side_pos ('left' | 'right') в page_blocks для размещения боковых блоков слева или справа от контента страницы
        $colsPbSide = $pdo->query("SHOW COLUMNS FROM page_blocks")->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array('side_pos', $colsPbSide, true)) {
            $pdo->exec("ALTER TABLE page_blocks ADD COLUMN side_pos ENUM('left','right') NOT NULL DEFAULT 'left' AFTER col_width");
        }

        // 4. Добавляем поля financial/inventory учёта в orders, если их ещё нет
        $colsOrd = $pdo->query("SHOW COLUMNS FROM orders")->fetchAll(PDO::FETCH_COLUMN);
        if (!in_array('payment_status', $colsOrd, true)) {
            $pdo->exec("ALTER TABLE orders ADD COLUMN payment_status ENUM('pending','paid','refunded') NOT NULL DEFAULT 'pending' AFTER payment_method");
        }
        if (!in_array('paid_amount', $colsOrd, true)) {
            $pdo->exec("ALTER TABLE orders ADD COLUMN paid_amount DECIMAL(10,2) NOT NULL DEFAULT 0.00 AFTER total_amount");
        }
        if (!in_array('stock_deducted', $colsOrd, true)) {
            $pdo->exec("ALTER TABLE orders ADD COLUMN stock_deducted TINYINT(1) NOT NULL DEFAULT 1 AFTER items_json");
        }

        // 5. Настройки безопасности и настраиваемого переключателя языков по умолчанию
        $secDefaults = [
            'sec_enabled'         => '1',
            'sec_block_vpn'       => '0',
            'sec_ddos_rpm'        => '90',
            'sec_auto_ban_score'  => '80',
            'sec_waf_enabled'     => '1',
            'sec_integrity_hash'  => '',
            'header_lang_codes'     => 'ru,en,ka,uk',
            'header_lang_style'     => 'buttons',
            'header_lang_align'     => 'end',
            'header_lang_show_flag' => '1',
            'header_lang_btn_size'  => 'sm',
            'header_width'          => 'inherit',
            'footer_width'          => 'inherit',
            'grid_auto_balance'     => '1',
            'header_cols_count'     => '0',
            'header_auto_vertical'  => '1',
            'default_currency'      => 'GEL',
            'currency_rates_json'   => '{"GEL":{"code":"GEL","symbol":"₾","name":"Грузинский лари","region":"Грузия","rate":1.0,"pos":"after"},"USD":{"code":"USD","symbol":"$","name":"Доллар США","region":"США / Мир","rate":0.37,"pos":"before"},"EUR":{"code":"EUR","symbol":"€","name":"Евро","region":"Европа","rate":0.34,"pos":"before"},"RUB":{"code":"RUB","symbol":"₽","name":"Российский рубль","region":"Россия","rate":33.50,"pos":"after"},"UAH":{"code":"UAH","symbol":"₴","name":"Украинская гривна","region":"Украина","rate":15.20,"pos":"after"}}',
            'backup_auto_enabled'   => '0',
            'backup_interval_hours' => '24',
            'backup_max_keep'       => '10',
            'backup_last_run_ts'    => '0',
            'backup_last_status'    => '',
            'mail_driver'           => 'mail',
            'mail_from_email'       => '',
            'mail_from_name'        => 'AliCMS',
            'smtp_host'             => '',
            'smtp_port'             => '587',
            'smtp_encryption'       => 'tls',
            'smtp_user'             => '',
            'smtp_pass'             => '',
            'admin_master_key_hash' => '',
            'admin_master_key_hint' => '',
        ];
        $st = $pdo->prepare("INSERT IGNORE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        foreach ($secDefaults as $k => $v) {
            $st->execute([$k, $v]);
        }

        // 6. Таблица одноразовых токенов сброса пароля с защитой от перебора (v5.8.3)
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS password_resets (
                id BIGINT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                email VARCHAR(190) NOT NULL,
                scope ENUM('admin','customer') NOT NULL DEFAULT 'customer',
                token_hash CHAR(64) NOT NULL UNIQUE,
                ip_address VARCHAR(45) NOT NULL DEFAULT '',
                attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
                expires_at DATETIME NOT NULL,
                used_at DATETIME DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_pr_email_scope (email, scope, created_at),
                INDEX idx_pr_expires (expires_at),
                INDEX idx_pr_ip_time (ip_address, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
        ");
    } catch (Throwable $e) {
        // Не прерываем работу витрины при отсутствии прав на DDL
    }
}

/**
 * Определение реального IP клиента с учётом прокси/CDN
 */
function alicmsGetClientIp(): string {
    $candidates = [
        $_SERVER['HTTP_CF_CONNECTING_IP'] ?? '',
        $_SERVER['HTTP_X_REAL_IP'] ?? '',
        $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '',
        $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0',
    ];
    foreach ($candidates as $raw) {
        if ($raw === '') continue;
        $parts = explode(',', $raw);
        $ip = trim($parts[0]);
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            return $ip;
        }
    }
    return '0.0.0.0';
}

/**
 * Многофакторное обнаружение подключений через VPN / Proxy / Tor / Datacenter ASN
 */
function alicmsDetectVpn(string $ip): array {
    if ($ip === '127.0.0.1' || $ip === '::1' || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return ['is_vpn' => 0, 'reason' => ''];
    }

    $reasons = [];

    // 1. Проверка характерных прокси/VPN HTTP-заголовков
    $proxyHeaders = [
        'HTTP_VIA', 'HTTP_X_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_X_PROXY_ID',
        'HTTP_PROXY_CONNECTION', 'HTTP_CLIENT_IP', 'HTTP_X_TOR', 'HTTP_X_VPN'
    ];
    foreach ($proxyHeaders as $hdr) {
        if (!empty($_SERVER[$hdr]) && $hdr !== 'HTTP_X_FORWARDED_FOR') {
            $reasons[] = "Proxy-заголовок ($hdr)";
        }
    }
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR']) && strpos($_SERVER['HTTP_X_FORWARDED_FOR'], ',') !== false) {
        $reasons[] = 'Цепочка прокси X-Forwarded-For';
    }

    // 2. Проверка PTR (Reverse DNS) на принадлежность к VPN-провайдерам, Tor-выходам и дата-центрам
    $ptr = @gethostbyaddr($ip);
    if ($ptr && $ptr !== $ip) {
        if (preg_match('/(vpn|proxy|tor-exit|exitnode|nord|expressvpn|mullvad|proton|surfshark|cyberghost|windscribe|privateinternet|digitalocean|linode|vultr|hetzner|ovh|amazonaws|googleusercontent|contabo|leaseweb|choopa|m247)/i', $ptr, $m)) {
            $reasons[] = 'VPN/Hosting PTR: ' . $m[1];
        }
    }

    // 3. Проверка известных диапазонов дата-центров и VPN-шлюзов
    $knownVpnPrefixes = [
        '185.220.100.', '185.220.101.', '185.220.102.', // Tor Exit Nodes
        '198.98.56.', '198.98.57.', '104.244.72.',      // Privacy/VPN relays
        '146.70.', '193.27.14.', '37.120.', '91.90.44.' // Commercial VPN ranges
    ];
    foreach ($knownVpnPrefixes as $pref) {
        if (strncmp($ip, $pref, strlen($pref)) === 0) {
            $reasons[] = 'Известный узел VPN/Tor (' . $pref . '*)';
            break;
        }
    }

    return [
        'is_vpn' => !empty($reasons) ? 1 : 0,
        'reason' => implode('; ', array_unique($reasons))
    ];
}

/**
 * Сканер ядра CMS на посторонние файлы-бэкдоры и модификацию критических скриптов
 */
function alicmsScanCoreIntegrity(string $rootDir): array {
    $coreFiles = ['index.php', 'admin.php', 'install.php', 'i18n_engine.php', 'themes.php', 'demo_catalog.php', 'security_core.php'];
    $suspiciousFiles = [];
    $dangerousSignatures = [
        'eval($_', 'base64_decode($_', 'gzinflate($_', 'shell_exec(', 'passthru(',
        'system($_', 'proc_open(', 'popen(', 'assert($_', 'preg_replace("/.*/e"'
    ];

    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($rootDir, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $file) {
        if (!$file->isFile()) continue;
        $ext = strtolower($file->getExtension());
        $rel = ltrim(str_replace($rootDir, '', $file->getPathname()), '/\\');
        if ($rel === 'backups' || strncmp($rel, 'backups/', 8) === 0 || strncmp($rel, 'backups\\', 8) === 0) continue;

        // Запрещённые исполняемые скрипты в папке загрузок uploads/
        if (strncmp($rel, 'uploads', 7) === 0 && in_array($ext, ['php', 'phtml', 'php5', 'php7', 'phar', 'cgi', 'pl', 'sh'], true)) {
            $suspiciousFiles[] = ['file' => $rel, 'issue' => 'Исполняемый файл в директории uploads/ (критический риск бэкдора)'];
            continue;
        }

        if (in_array($ext, ['php', 'phtml', 'inc'], true)) {
            $content = @file_get_contents($file->getPathname());
            if ($content !== false) {
                foreach ($dangerousSignatures as $sig) {
                    if (stripos($content, $sig) !== false && $file->getFilename() !== 'security_core.php') {
                        $suspiciousFiles[] = ['file' => $rel, 'issue' => "Обнаружена сигнатура веб-шелла/бэкдора: {$sig}"];
                        break;
                    }
                }
            }
        }
    }

    $hashes = [];
    foreach ($coreFiles as $cf) {
        $full = $rootDir . DIRECTORY_SEPARATOR . $cf;
        if (file_exists($full)) {
            $hashes[$cf] = hash_file('sha256', $full);
        }
    }

    return [
        'core_hashes' => $hashes,
        'suspicious'  => $suspiciousFiles,
        'clean'       => empty($suspiciousFiles)
    ];
}

/**
 * Главный защитный барьер ядра CMS (вызывается в самом начале index.php и admin.php)
 */
function alicmsSecurityFirewall(PDO $pdo, array $settings, bool $isAdminZone = false): void {
    alicmsEnsureCoreSchema($pdo);

    if (!headers_sent()) {
        header('X-Frame-Options: SAMEORIGIN');
        header('X-Content-Type-Options: nosniff');
        header('X-XSS-Protection: 1; mode=block');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header("Permissions-Policy: geolocation=(), microphone=(), camera=()");
    }

    $ip = alicmsGetClientIp();
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    $uri = substr($_SERVER['REQUEST_URI'] ?? '/', 0, 490);
    $ua = substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 340);

    // 1. Индивидуальный чёрный список IP
    $banStmt = $pdo->prepare("SELECT id, reason FROM blocked_ips WHERE ip_address = ? AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1");
    $banStmt->execute([$ip]);
    $bannedRow = $banStmt->fetch(PDO::FETCH_ASSOC);
    if ($bannedRow) {
        $pdo->prepare("INSERT INTO security_logs (ip_address, request_method, request_uri, user_agent, threat_type, threat_score, action_taken) VALUES (?, ?, ?, ?, 'ip_blacklist', 100, 'blocked')")
            ->execute([$ip, $method, $uri, $ua]);
        http_response_code(403);
        exit('<!doctype html><meta charset="utf-8"><title>403 Access Denied</title><div style="font-family:sans-serif;max-width:520px;margin:80px auto;padding:30px;border:2px solid #dc3545;border-radius:16px;text-align:center;"><h2 style="color:#dc3545;">403 — Доступ с вашего IP-адреса заблокирован</h2><p>IP: <b>' . htmlspecialchars($ip) . '</b></p><p style="color:#666;">Причина: ' . htmlspecialchars($bannedRow['reason']) . '</p></div>');
    }

    if (($settings['sec_enabled'] ?? '1') !== '1') {
        return;
    }

    // 2. Детекция VPN / Proxy / Tor
    $vpnInfo = alicmsDetectVpn($ip);
    $isVpn = (int)$vpnInfo['is_vpn'];
    $vpnReason = $vpnInfo['reason'];

    if ($isVpn === 1 && ($settings['sec_block_vpn'] ?? '0') === '1' && !$isAdminZone) {
        $pdo->prepare("INSERT INTO security_logs (ip_address, is_vpn, vpn_reason, request_method, request_uri, user_agent, threat_type, threat_score, action_taken) VALUES (?, 1, ?, ?, ?, ?, 'vpn_blocked', 85, 'blocked')")
            ->execute([$ip, $vpnReason, $method, $uri, $ua]);
        http_response_code(403);
        exit('<!doctype html><meta charset="utf-8"><title>403 VPN Blocked</title><div style="font-family:sans-serif;max-width:520px;margin:80px auto;padding:30px;border:2px solid #fd7e14;border-radius:16px;text-align:center;"><h2 style="color:#fd7e14;">Доступ через VPN / Proxy запрещён</h2><p>Отключите VPN или прокси-сервер для продолжения работы с сайтом.</p><small style="color:#888;">IP: ' . htmlspecialchars($ip) . '</small></div>');
    }

    // 3. Anti-DDoS защита (контроль частоты запросов в минуту с одного IP)
    $maxRpm = max(20, min(1000, (int)($settings['sec_ddos_rpm'] ?? 90)));
    $rateStmt = $pdo->prepare("SELECT COUNT(*) FROM security_logs WHERE ip_address = ? AND created_at >= (NOW() - INTERVAL 1 MINUTE)");
    $rateStmt->execute([$ip]);
    $rpmCount = (int)$rateStmt->fetchColumn();

    if ($rpmCount >= $maxRpm) {
        if ($rpmCount >= ($maxRpm * 2)) {
            $pdo->prepare("INSERT IGNORE INTO blocked_ips (ip_address, reason, blocked_by, expires_at) VALUES (?, ?, 'Anti-DDoS Core', DATE_ADD(NOW(), INTERVAL 15 MINUTE))")
                ->execute([$ip, "Авто-блокировка Anti-DDoS ({$rpmCount} req/min)"]);
        }
        $pdo->prepare("INSERT INTO security_logs (ip_address, is_vpn, vpn_reason, request_method, request_uri, user_agent, threat_type, threat_score, action_taken) VALUES (?, ?, ?, ?, ?, ?, 'ddos_flood', 95, 'blocked')")
            ->execute([$ip, $isVpn, $vpnReason, $method, $uri, $ua]);
        http_response_code(429);
        header('Retry-After: 60');
        exit('<!doctype html><meta charset="utf-8"><title>429 Too Many Requests</title><div style="font-family:sans-serif;max-width:520px;margin:80px auto;padding:30px;border:2px solid #dc3545;border-radius:16px;text-align:center;"><h2>429 — Слишком много запросов (Anti-DDoS)</h2><p>Превышен лимит частоты обращений к серверу. Повторите попытку через 60 секунд.</p></div>');
    }

    // 4. WAF-инспекция входных параметров (SQLi, XSS, LFI, RCE/Backdoor)
    $threatType = 'clean';
    $threatScore = $isVpn ? 25 : 0;

    if (($settings['sec_waf_enabled'] ?? '1') === '1') {
        $payloadPool = urldecode($uri) . ' ' . json_encode($_GET, JSON_UNESCAPED_UNICODE);
        if (!$isAdminZone) {
            $payloadPool .= ' ' . json_encode($_POST, JSON_UNESCAPED_UNICODE);
        }

        $wafRules = [
            'sqli_attack'   => '/(\bunion\b\s+\bselect\b|\bselect\b.+\bfrom\b\s+information_schema|\bdrop\b\s+\btable\b|\bbenchmark\s*\(|\bsleep\s*\(\s*\d+\s*\)|0x[0-9a-f]{8,})/i',
            'xss_attack'    => '/(<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=|document\.cookie|<iframe\b)/i',
            'lfi_traversal' => '/(\.\.\/|\.\.\\\\|\/etc\/passwd|boot\.ini|php:\/\/input|php:\/\/filter|expect:\/\/)/i',
            'rce_backdoor'  => '/(\beval\s*\(|\bbase64_decode\s*\(|\bsystem\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|<\?php)/i',
        ];

        foreach ($wafRules as $ruleName => $pattern) {
            if (preg_match($pattern, $payloadPool)) {
                $threatType = $ruleName;
                $threatScore = 95;
                break;
            }
        }

        if (!empty($_FILES)) {
            foreach ($_FILES as $fInfo) {
                $fname = is_array($fInfo['name'] ?? '') ? implode(',', $fInfo['name']) : (string)($fInfo['name'] ?? '');
                if (preg_match('/\.(php\d*|phtml|phar|cgi|pl|sh|exe|bat|jsp|asp\w*)$/i', $fname)) {
                    $threatType = 'backdoor_upload';
                    $threatScore = 100;
                    break;
                }
            }
        }
    }

    if ($threatScore >= 90) {
        $autoBanThreshold = (int)($settings['sec_auto_ban_score'] ?? 80);
        if ($autoBanThreshold > 0 && $threatScore >= $autoBanThreshold) {
            $pdo->prepare("INSERT IGNORE INTO blocked_ips (ip_address, reason, blocked_by, expires_at) VALUES (?, ?, 'WAF Core Shield', DATE_ADD(NOW(), INTERVAL 24 HOUR))")
                ->execute([$ip, "WAF авто-блокировка: {$threatType}"]);
        }
        $pdo->prepare("INSERT INTO security_logs (ip_address, is_vpn, vpn_reason, request_method, request_uri, user_agent, threat_type, threat_score, action_taken) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'blocked')")
            ->execute([$ip, $isVpn, $vpnReason, $method, $uri, $ua, $threatType, $threatScore]);
        http_response_code(403);
        exit('<!doctype html><meta charset="utf-8"><title>403 WAF Blocked</title><div style="font-family:sans-serif;max-width:520px;margin:80px auto;padding:30px;border:2px solid #dc3545;border-radius:16px;text-align:center;"><h2 style="color:#dc3545;">403 — Запрос заблокирован системой безопасности ядра (WAF)</h2><p>Обнаружена потенциально опасная сигнатура: <b>' . htmlspecialchars($threatType) . '</b></p></div>');
    }

    if (!isset($_POST['save_visual_order'])) {
        $pdo->prepare("INSERT INTO security_logs (ip_address, is_vpn, vpn_reason, request_method, request_uri, user_agent, threat_type, threat_score, action_taken) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'allowed')")
            ->execute([$ip, $isVpn, $vpnReason, $method, $uri, $ua, $threatType, $threatScore]);
    }
}


/**
 * Автоматическая адаптация ширины блоков (0..12) для равномерного и симметричного расположения в 12-колоночной сетке.
 * - Блоки с шириной 0 скрываются на витрине.
 * - Блоки в каждой строке (сумма <= 12) пропорционально растягиваются до полных 12 колонок (с распределением остатка от центра к краям),
 *   чтобы не оставалось пустых дыр справа и ряд был симметричным.
 */
function alicmsComputeAdaptiveGrid(array $blocks, bool $autoBalance = true): array {
    $visible = [];
    foreach ($blocks as $b) {
        $rawW = max(0, min(12, (int)($b['col_width'] ?? 12)));
        if ($rawW === 0) {
            continue; // 0 = скрытый / нулевая ширина
        }
        $b['_raw_w'] = $rawW;
        $b['_adapted_w'] = $rawW;
        $visible[] = $b;
    }
    if (!$autoBalance || empty($visible)) {
        return $visible;
    }

    // Группируем блоки в строки по правилу суммы ширины <= 12
    $rows = [];
    $curRow = [];
    $curSum = 0;
    foreach ($visible as $idx => $item) {
        $w = $item['_raw_w'];
        if (!empty($curRow) && ($curSum + $w > 12)) {
            $rows[] = $curRow;
            $curRow = [];
            $curSum = 0;
        }
        $curRow[] = $idx;
        $curSum += $w;
    }
    if (!empty($curRow)) {
        $rows[] = $curRow;
    }

    // Выравниваем каждую строку до 12 колонок симметрично
    foreach ($rows as $rowIndices) {
        $n = count($rowIndices);
        if ($n === 1) {
            $visible[$rowIndices[0]]['_adapted_w'] = 12;
            continue;
        }
        $sum = 0;
        foreach ($rowIndices as $i) {
            $sum += $visible[$i]['_raw_w'];
        }
        if ($sum === 12 || $sum <= 0) {
            continue;
        }

        // Пропорциональное масштабирование + симметричное распределение остатка
        $scaled = [];
        $used = 0;
        foreach ($rowIndices as $pos => $i) {
            $val = max(1, (int)floor(($visible[$i]['_raw_w'] / $sum) * 12));
            $scaled[$pos] = $val;
            $used += $val;
        }
        $rem = 12 - $used;
        // Распределяем оставшиеся колонки симметрично (сначала центральные элементы, затем края)
        $order = [];
        $left = 0;
        $right = $n - 1;
        while ($left <= $right) {
            if ($left === $right) {
                $order[] = $left;
            } else {
                $order[] = $left;
                $order[] = $right;
            }
            $left++;
            $right--;
        }
        $order = array_reverse($order); // от центра к краям
        $step = 0;
        while ($rem > 0) {
            $pos = $order[$step % $n];
            $scaled[$pos]++;
            $rem--;
            $step++;
        }
        foreach ($rowIndices as $pos => $i) {
            $visible[$i]['_adapted_w'] = min(12, $scaled[$pos]);
        }
    }

    return $visible;
}


/**
 * Единый расчёт реального макета страницы (левая боковая колонка, центральный поток контента, правая боковая колонка).
 * Используется одновременно на витрине (index.php) и в визуальном конструкторе (admin.php),
 * чтобы расположение боковых блоков в конструкторе точно совпадало с реальной страницей сайта.
 */
function alicmsBuildPageColumns(array $blocks, bool $autoBalance = true, bool $includeInactive = false): array {
    $leftSide = [];
    $rightSide = [];
    $mainFlow = [];

    foreach ($blocks as $b) {
        $isAct = ((int)($b['is_active'] ?? 1)) === 1;
        $rawW = max(0, min(12, (int)($b['col_width'] ?? 12)));
        $sidePos = (($b['side_pos'] ?? 'left') === 'right') ? 'right' : 'left';
        $b['_raw_w'] = $rawW;
        $b['_adapted_w'] = $rawW;

        if (!$includeInactive && (!$isAct || $rawW === 0)) {
            continue;
        }

        if (in_array($b['block_type'], ['category_menu', 'product_sort'], true) && $rawW > 0 && $rawW <= 5) {
            if ($sidePos === 'right') {
                $rightSide[] = $b;
            } else {
                $leftSide[] = $b;
            }
        } else {
            $mainFlow[] = $b;
        }
    }

    $leftW = 0;
    foreach ($leftSide as $sb) {
        if (((int)($sb['is_active'] ?? 1)) === 1 && (int)$sb['_raw_w'] > 0) {
            $leftW = max($leftW, (int)$sb['_raw_w']);
        }
    }
    if (!empty($leftSide) && $leftW === 0) {
        $leftW = 3; // для превью неактивных блоков в конструкторе
    }
    if ($leftW > 0) {
        $leftW = max(2, min(5, $leftW));
    }

    $rightW = 0;
    foreach ($rightSide as $sb) {
        if (((int)($sb['is_active'] ?? 1)) === 1 && (int)$sb['_raw_w'] > 0) {
            $rightW = max($rightW, (int)$sb['_raw_w']);
        }
    }
    if (!empty($rightSide) && $rightW === 0) {
        $rightW = 3;
    }
    if ($rightW > 0) {
        $rightW = max(2, min(5, $rightW));
    }

    // Гарантируем место под центральный контент (минимум 4 колонки)
    if ($leftW + $rightW > 8) {
        $rightW = max(2, 8 - $leftW);
    }
    $mainW = max(4, 12 - $leftW - $rightW);

    $adaptedMain = $includeInactive
        ? $mainFlow
        : alicmsComputeAdaptiveGrid($mainFlow, $autoBalance);

    return [
        'left_blocks'  => $leftSide,
        'right_blocks' => $rightSide,
        'main_blocks'  => $adaptedMain,
        'left_w'       => $leftW,
        'right_w'      => $rightW,
        'main_w'       => $mainW,
    ];
}


/**
 * Формирование однострочной симметричной шапки сайта с ограничением по количеству горизонтальных блоков
 * и автоматическим расчётом вертикальных размеров (высоты и отступов) для симметрии по вертикали.
 *
 * @param array $headerBlocks Активные блоки шапки
 * @param int   $targetCols   Количество горизонтальных блоков (0 = все активные блоки в одну строку, 1..8 = точное кол-во горизонтальных блоков)
 * @param int   $headerMinH   Минимальная высота шапки в пикселях
 * @return array ['blocks' => array, 'count' => int, 'slot_h' => int, 'font_scale' => float]
 */
function alicmsBuildSingleRowHeader(array $headerBlocks, int $targetCols = 0, int $headerMinH = 132): array {
    $active = [];
    foreach ($headerBlocks as $hb) {
        $rawW = max(0, min(12, (int)($hb['col_width'] ?? 2)));
        if ($rawW === 0) {
            continue;
        }
        $hb['_raw_w'] = $rawW;
        $active[] = $hb;
    }

    if ($targetCols > 0 && count($active) > $targetCols) {
        $active = array_slice($active, 0, $targetCols);
    }

    $count = count($active);
    if ($count === 0) {
        return [
            'blocks'     => [],
            'count'      => 0,
            'slot_h'     => max(44, $headerMinH - 16),
            'font_scale' => 1.0,
        ];
    }

    // Пропорциональный расчёт весов flex-grow для одной неразрывной горизонтальной строки
    $totalWeight = 0;
    foreach ($active as $item) {
        $totalWeight += max(1, (int)$item['_raw_w']);
    }
    foreach ($active as &$item) {
        $w = max(1, (int)$item['_raw_w']);
        $item['_flex_grow'] = round(($w / max(1, $totalWeight)) * 12, 2);
        $item['_pct_w']     = round(($w / max(1, $totalWeight)) * 100, 2);
    }
    unset($item);

    // Автоматический расчёт вертикальной высоты каждого слота шапки для симметричного выравнивания по центру
    $innerH = max(48, $headerMinH - 16);
    $slotH  = max(42, min(260, $innerH));
    // Плавный коэффициент масштаба элементов при большом количестве блоков в одной строке
    $fontScale = ($count >= 6) ? 0.90 : (($count === 5) ? 0.95 : 1.0);

    return [
        'blocks'     => $active,
        'count'      => $count,
        'slot_h'     => $slotH,
        'font_scale' => $fontScale,
    ];
}


/**
 * Региональные валюты магазина. Базовая валюта каталога и цен по умолчанию — грузинский лари (GEL, ₾).
 */
function alicmsGetCurrencies(array $settings = []): array {
    $fallback = [
        'GEL' => ['code' => 'GEL', 'symbol' => '₾', 'name' => 'Грузинский лари',  'region' => 'Грузия',    'rate' => 1.0,   'pos' => 'after'],
        'USD' => ['code' => 'USD', 'symbol' => '$', 'name' => 'Доллар США',       'region' => 'США / Мир', 'rate' => 0.37,  'pos' => 'before'],
        'EUR' => ['code' => 'EUR', 'symbol' => '€', 'name' => 'Евро',             'region' => 'Европа',    'rate' => 0.34,  'pos' => 'before'],
        'RUB' => ['code' => 'RUB', 'symbol' => '₽', 'name' => 'Российский рубль', 'region' => 'Россия',    'rate' => 33.50, 'pos' => 'after'],
        'UAH' => ['code' => 'UAH', 'symbol' => '₴', 'name' => 'Украинская гривна','region' => 'Украина',   'rate' => 15.20, 'pos' => 'after'],
    ];
    $rawJson = $settings['currency_rates_json'] ?? '';
    if ($rawJson !== '') {
        $decoded = json_decode($rawJson, true);
        if (is_array($decoded) && !empty($decoded)) {
            $result = [];
            foreach ($decoded as $code => $item) {
                $c = strtoupper(trim((string)$code));
                if ($c === '' || !is_array($item)) continue;
                $rate = (float)($item['rate'] ?? 1.0);
                if ($c === 'GEL') $rate = 1.0;
                if ($rate <= 0) $rate = 1.0;
                $result[$c] = [
                    'code'   => $c,
                    'symbol' => (string)($item['symbol'] ?? $c),
                    'name'   => (string)($item['name'] ?? $c),
                    'region' => (string)($item['region'] ?? $c),
                    'rate'   => $rate,
                    'pos'    => (($item['pos'] ?? 'after') === 'before') ? 'before' : 'after',
                ];
            }
            if (!empty($result)) {
                return $result;
            }
        }
    }
    return $fallback;
}

function alicmsResolveActiveCurrency(array $settings = []): array {
    $currencies = alicmsGetCurrencies($settings);
    $defaultCode = strtoupper(trim((string)($settings['default_currency'] ?? 'GEL')));
    if (!isset($currencies[$defaultCode])) {
        $defaultCode = isset($currencies['GEL']) ? 'GEL' : array_key_first($currencies);
    }

    if (isset($_GET['currency'])) {
        $req = strtoupper(trim((string)$_GET['currency']));
        if (isset($currencies[$req])) {
            $_SESSION['alicms_currency'] = $req;
        }
    }

    $activeCode = strtoupper((string)($_SESSION['alicms_currency'] ?? $defaultCode));
    if (!isset($currencies[$activeCode])) {
        $activeCode = $defaultCode;
        $_SESSION['alicms_currency'] = $activeCode;
    }

    return $currencies[$activeCode];
}

function alicmsConvertPrice(float $baseGelAmount, array $currency): float {
    $rate = (float)($currency['rate'] ?? 1.0);
    if ($rate <= 0) $rate = 1.0;
    return round($baseGelAmount * $rate, 2);
}

function alicmsFormatPrice(float $baseGelAmount, array $currency, bool $withCode = false): string {
    $converted = alicmsConvertPrice($baseGelAmount, $currency);
    $formatted = number_format($converted, 2, '.', ' ');
    $sym = htmlspecialchars((string)($currency['symbol'] ?? '₾'), ENT_QUOTES, 'UTF-8');
    $codeSuffix = $withCode ? ' <small class="opacity-75">(' . htmlspecialchars((string)($currency['code'] ?? 'GEL'), ENT_QUOTES, 'UTF-8') . ')</small>' : '';
    if (($currency['pos'] ?? 'after') === 'before') {
        return $sym . $formatted . $codeSuffix;
    }
    return $formatted . ' ' . $sym . $codeSuffix;
}


/**
 * =========================================================================
 * МОДУЛЬ ПОЛНОГО РЕЗЕРВНОГО КОПИРОВАНИЯ (САЙТ + БАЗА ДАННЫХ),
 * ВОССТАНОВЛЕНИЯ ИЗ АРХИВА НА СЕРВЕРЕ И ПЛАНИРОВЩИКА АВТО-БЭКАПОВ (PHP 7.4+)
 * =========================================================================
 */

function alicmsGetBackupDir(string $rootDir = __DIR__): string {
    $dir = rtrim($rootDir, '/\\') . DIRECTORY_SEPARATOR . 'backups';
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $hta = $dir . DIRECTORY_SEPARATOR . '.htaccess';
    if (!file_exists($hta)) {
        @file_put_contents($hta, "Options -Indexes\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n");
    }
    $idx = $dir . DIRECTORY_SEPARATOR . 'index.html';
    if (!file_exists($idx)) {
        @file_put_contents($idx, '');
    }
    return $dir;
}

function alicmsFormatBytes(int $bytes): string {
    if ($bytes < 1024) return $bytes . ' Б';
    if ($bytes < 1048576) return round($bytes / 1024, 1) . ' КБ';
    if ($bytes < 1073741824) return round($bytes / 1048576, 2) . ' МБ';
    return round($bytes / 1073741824, 2) . ' ГБ';
}

function alicmsGenerateSqlDump(PDO $pdo): string {
    $out = [];
    $out[] = "-- AliCMS v5.8.2 Full SQL Database Dump";
    $out[] = "-- Generated at: " . date('Y-m-d H:i:s');
    $out[] = "-- PHP Version: " . PHP_VERSION;
    $out[] = "SET NAMES utf8mb4;";
    $out[] = "SET FOREIGN_KEY_CHECKS = 0;";
    $out[] = "SET SQL_MODE = 'NO_AUTO_VALUE_ON_ZERO';";
    $out[] = "";

    $tables = $pdo->query("SHOW TABLES")->fetchAll(PDO::FETCH_COLUMN);
    foreach ($tables as $table) {
        $safeTable = str_replace('`', '``', (string)$table);
        $createRow = $pdo->query("SHOW CREATE TABLE `{$safeTable}`")->fetch(PDO::FETCH_ASSOC);
        $createSql = '';
        if (is_array($createRow)) {
            $vals = array_values($createRow);
            $createSql = (string)($vals[1] ?? '');
        }
        if ($createSql === '') continue;

        $out[] = "-- --------------------------------------------------------";
        $out[] = "-- Structure for table `{$safeTable}`";
        $out[] = "-- --------------------------------------------------------";
        $out[] = "DROP TABLE IF EXISTS `{$safeTable}`;";
        $out[] = $createSql . ";";
        $out[] = "";

        $stmt = $pdo->query("SELECT * FROM `{$safeTable}`");
        $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
        if (!empty($rows)) {
            $cols = array_keys($rows[0]);
            $colList = '`' . implode('`, `', array_map(function ($c) {
                return str_replace('`', '``', (string)$c);
            }, $cols)) . '`';

            $chunks = array_chunk($rows, 100);
            foreach ($chunks as $chunk) {
                $valGroups = [];
                foreach ($chunk as $r) {
                    $escapedVals = [];
                    foreach ($cols as $c) {
                        $v = $r[$c];
                        if ($v === null) {
                            $escapedVals[] = 'NULL';
                        } elseif (is_int($v) || is_float($v)) {
                            $escapedVals[] = (string)$v;
                        } else {
                            $escapedVals[] = $pdo->quote((string)$v);
                        }
                    }
                    $valGroups[] = '(' . implode(', ', $escapedVals) . ')';
                }
                $out[] = "INSERT INTO `{$safeTable}` ({$colList}) VALUES\n" . implode(",\n", $valGroups) . ";";
            }
            $out[] = "";
        }
    }

    $out[] = "SET FOREIGN_KEY_CHECKS = 1;";
    $out[] = "-- End of AliCMS SQL Dump";
    return implode("\n", $out) . "\n";
}

function alicmsCreateFullBackup(PDO $pdo, string $type = 'manual', string $rootDir = __DIR__): array {
    if (!class_exists('ZipArchive')) {
        return ['ok' => false, 'error' => 'Расширение PHP ZipArchive не установлено на сервере.'];
    }
    @set_time_limit(300);

    $rootDir = rtrim($rootDir, '/\\');
    $backupDir = alicmsGetBackupDir($rootDir);
    $prefix = ($type === 'auto') ? 'alicms-auto-backup-' : 'alicms-backup-';
    $filename = $prefix . date('Y-m-d_H-i-s') . '-' . substr(bin2hex(random_bytes(3)), 0, 6) . '.zip';
    $zipPath = $backupDir . DIRECTORY_SEPARATOR . $filename;

    $sqlDump = alicmsGenerateSqlDump($pdo);

    $zip = new ZipArchive();
    if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        return ['ok' => false, 'error' => 'Не удалось создать ZIP-архив в директории backups/.'];
    }

    $zip->addFromString('database.sql', $sqlDump);

    $filesCount = 0;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($rootDir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );

    foreach ($it as $item) {
        $fullPath = $item->getPathname();
        $relPath = ltrim(str_replace('\\', '/', substr($fullPath, strlen($rootDir))), '/');
        if ($relPath === '') continue;

        if ($relPath === 'backups' || strncmp($relPath, 'backups/', 8) === 0) continue;
        if ($relPath === '.git' || strncmp($relPath, '.git/', 5) === 0) continue;

        if ($item->isDir()) {
            $zip->addEmptyDir('site/' . $relPath);
        } elseif ($item->isFile()) {
            $zip->addFile($fullPath, 'site/' . $relPath);
            $filesCount++;
        }
    }

    $manifest = [
        'cms'         => 'AliCMS',
        'version'     => defined('ALICMS_VERSION') ? ALICMS_VERSION : '5.7',
        'type'        => $type,
        'created_at'  => date('Y-m-d H:i:s'),
        'php_version' => PHP_VERSION,
        'files_count' => $filesCount,
        'sql_bytes'   => strlen($sqlDump),
    ];
    $zip->addFromString('backup_manifest.json', json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
    $zip->close();

    $sizeBytes = file_exists($zipPath) ? (int)filesize($zipPath) : 0;

    return [
        'ok'          => true,
        'filename'    => $filename,
        'path'        => $zipPath,
        'size_bytes'  => $sizeBytes,
        'files_count' => $filesCount,
        'created_at'  => $manifest['created_at'],
    ];
}

function alicmsListBackups(string $rootDir = __DIR__): array {
    $backupDir = alicmsGetBackupDir($rootDir);
    $list = [];
    $items = @scandir($backupDir);
    if (!is_array($items)) return [];

    foreach ($items as $f) {
        if ($f === '.' || $f === '..') continue;
        if (strtolower(pathinfo($f, PATHINFO_EXTENSION)) !== 'zip') continue;
        $full = $backupDir . DIRECTORY_SEPARATOR . $f;
        if (!is_file($full)) continue;

        $isAuto = (strncmp($f, 'alicms-auto-backup-', 19) === 0);
        $meta = [];
        if (class_exists('ZipArchive')) {
            $za = new ZipArchive();
            if ($za->open($full) === true) {
                $rawM = $za->getFromName('backup_manifest.json');
                if (is_string($rawM)) {
                    $dec = json_decode($rawM, true);
                    if (is_array($dec)) $meta = $dec;
                }
                $za->close();
            }
        }

        $list[] = [
            'filename'    => $f,
            'size_bytes'  => (int)filesize($full),
            'mtime'       => (int)filemtime($full),
            'created_at'  => $meta['created_at'] ?? date('Y-m-d H:i:s', (int)filemtime($full)),
            'type'        => $meta['type'] ?? ($isAuto ? 'auto' : 'manual'),
            'version'     => $meta['version'] ?? '—',
            'files_count' => (int)($meta['files_count'] ?? 0),
        ];
    }

    usort($list, function ($a, $b) {
        return $b['mtime'] <=> $a['mtime'];
    });
    return $list;
}

function alicmsEnforceBackupRetention(int $maxKeep = 10, string $rootDir = __DIR__): void {
    $maxKeep = max(1, min(100, $maxKeep));
    $all = alicmsListBackups($rootDir);
    if (count($all) <= $maxKeep) return;
    $backupDir = alicmsGetBackupDir($rootDir);
    $toDelete = array_slice($all, $maxKeep);
    foreach ($toDelete as $item) {
        $target = $backupDir . DIRECTORY_SEPARATOR . basename($item['filename']);
        if (is_file($target)) {
            @unlink($target);
        }
    }
}

function alicmsExecuteSqlScript(PDO $pdo, string $sql): void {
    $len = strlen($sql);
    $buffer = '';
    $inSingle = false;
    $inDouble = false;
    $inBacktick = false;
    $inLineComment = false;
    $inBlockComment = false;

    for ($i = 0; $i < $len; $i++) {
        $ch = $sql[$i];
        $next = ($i + 1 < $len) ? $sql[$i + 1] : '';

        if ($inLineComment) {
            if ($ch === "\n") {
                $inLineComment = false;
            }
            continue;
        }
        if ($inBlockComment) {
            if ($ch === '*' && $next === '/') {
                $inBlockComment = false;
                $i++;
            }
            continue;
        }

        if (!$inSingle && !$inDouble && !$inBacktick) {
            if (($ch === '-' && $next === '-' && ($i + 2 < $len && ($sql[$i + 2] === ' ' || $sql[$i + 2] === "\t" || $sql[$i + 2] === "\r" || $sql[$i + 2] === "\n"))) || $ch === '#') {
                $inLineComment = true;
                continue;
            }
            if ($ch === '/' && $next === '*') {
                $inBlockComment = true;
                $i++;
                continue;
            }
        }

        if ($ch === '\\' && ($inSingle || $inDouble)) {
            $buffer .= $ch;
            if ($i + 1 < $len) {
                $buffer .= $sql[$i + 1];
                $i++;
            }
            continue;
        }

        if ($ch === "'" && !$inDouble && !$inBacktick) {
            $inSingle = !$inSingle;
        } elseif ($ch === '"' && !$inSingle && !$inBacktick) {
            $inDouble = !$inDouble;
        } elseif ($ch === '`' && !$inSingle && !$inDouble) {
            $inBacktick = !$inBacktick;
        }

        if ($ch === ';' && !$inSingle && !$inDouble && !$inBacktick) {
            $stmtSql = trim($buffer);
            if ($stmtSql !== '') {
                $pdo->exec($stmtSql);
            }
            $buffer = '';
        } else {
            $buffer .= $ch;
        }
    }

    $tail = trim($buffer);
    if ($tail !== '') {
        $pdo->exec($tail);
    }
}

function alicmsRestoreFromBackup(PDO $pdo, string $filename, bool $restoreFiles = true, bool $restoreDb = true, string $rootDir = __DIR__): array {
    if (!class_exists('ZipArchive')) {
        return ['ok' => false, 'error' => 'Расширение PHP ZipArchive не установлено на сервере.'];
    }
    @set_time_limit(300);

    $safeName = basename($filename);
    if ($safeName === '' || strtolower(pathinfo($safeName, PATHINFO_EXTENSION)) !== 'zip') {
        return ['ok' => false, 'error' => 'Некорректное имя файла резервной копии.'];
    }

    $rootDir = rtrim($rootDir, '/\\');
    $backupDir = alicmsGetBackupDir($rootDir);
    $zipPath = $backupDir . DIRECTORY_SEPARATOR . $safeName;
    if (!is_file($zipPath)) {
        return ['ok' => false, 'error' => 'Файл резервной копии не найден на сервере.'];
    }

    $zip = new ZipArchive();
    if ($zip->open($zipPath) !== true) {
        return ['ok' => false, 'error' => 'Не удалось открыть ZIP-архив резервной копии.'];
    }

    $sqlContent = $zip->getFromName('database.sql');
    if ($restoreDb && ($sqlContent === false || trim($sqlContent) === '')) {
        $zip->close();
        return ['ok' => false, 'error' => 'В выбранном архиве отсутствует дамп базы данных (database.sql).'];
    }

    $restoredFiles = 0;
    if ($restoreFiles) {
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $entryName = $zip->getNameIndex($i);
            if (!is_string($entryName) || strncmp($entryName, 'site/', 5) !== 0) continue;
            $rel = substr($entryName, 5);
            if ($rel === '' || strpos($rel, '..') !== false) continue;
            if ($rel === 'backups' || strncmp($rel, 'backups/', 8) === 0) continue;
            // Защита config.php текущего сервера от перезаписи, если конфиг уже существует
            if ($rel === 'config.php' && file_exists($rootDir . DIRECTORY_SEPARATOR . 'config.php')) continue;

            $targetPath = $rootDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
            if (substr($entryName, -1) === '/') {
                if (!is_dir($targetPath)) {
                    @mkdir($targetPath, 0755, true);
                }
            } else {
                $parentDir = dirname($targetPath);
                if (!is_dir($parentDir)) {
                    @mkdir($parentDir, 0755, true);
                }
                $data = $zip->getFromIndex($i);
                if ($data !== false) {
                    @file_put_contents($targetPath, $data);
                    $restoredFiles++;
                }
            }
        }
    }

    $zip->close();

    if ($restoreDb && is_string($sqlContent)) {
        try {
            alicmsExecuteSqlScript($pdo, $sqlContent);
        } catch (Throwable $e) {
            return ['ok' => false, 'error' => 'Ошибка восстановления базы данных: ' . $e->getMessage()];
        }
    }

    return [
        'ok'             => true,
        'restored_files' => $restoredFiles,
        'restored_db'    => $restoreDb,
    ];
}

function alicmsRunScheduledBackup(PDO $pdo, array $settings, string $rootDir = __DIR__): void {
    if (($settings['backup_auto_enabled'] ?? '0') !== '1') return;

    $intervalHours = max(1, min(720, (int)($settings['backup_interval_hours'] ?? 24)));
    $lastRunTs = (int)($settings['backup_last_run_ts'] ?? 0);
    $now = time();

    if ($lastRunTs > 0 && ($now - $lastRunTs) < ($intervalHours * 3600)) {
        return;
    }

    $backupDir = alicmsGetBackupDir($rootDir);
    $lockFile = $backupDir . DIRECTORY_SEPARATOR . '.backup_cron.lock';
    $fp = @fopen($lockFile, 'c+');
    if (!$fp || !@flock($fp, LOCK_EX | LOCK_NB)) {
        if ($fp) @fclose($fp);
        return;
    }

    try {
        $stCheck = $pdo->prepare("SELECT setting_val FROM settings WHERE setting_key = 'backup_last_run_ts' LIMIT 1");
        $stCheck->execute();
        $dbLastTs = (int)($stCheck->fetchColumn() ?: 0);
        if ($dbLastTs > 0 && ($now - $dbLastTs) < ($intervalHours * 3600)) {
            return;
        }

        $stUpd = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $stUpd->execute(['backup_last_run_ts', (string)$now]);

        $res = alicmsCreateFullBackup($pdo, 'auto', $rootDir);
        if (!empty($res['ok'])) {
            $maxKeep = max(1, min(100, (int)($settings['backup_max_keep'] ?? 10)));
            alicmsEnforceBackupRetention($maxKeep, $rootDir);
            $stUpd->execute(['backup_last_status', 'OK: ' . $res['filename'] . ' (' . $res['created_at'] . ')']);
        } else {
            $stUpd->execute(['backup_last_status', 'ERROR: ' . ($res['error'] ?? 'Unknown')]);
        }
    } catch (Throwable $e) {
        // Тихо игнорируем сбой в фоновом планировщике
    } finally {
        @flock($fp, LOCK_UN);
        @fclose($fp);
    }
}


/**
 * =========================================================================
 * МОДУЛЬ ФАЙЛОВОГО МЕНЕДЖЕРА АДМИНИСТРАТИВНОЙ ПАНЕЛИ (PHP 7.4+)
 * =========================================================================
 */

function alicmsFmResolvePath(string $relPath, string $rootDir = __DIR__): ?string {
    $rootReal = realpath($rootDir);
    if ($rootReal === false) return null;

    $clean = str_replace(['\\', "\0"], ['/', ''], $relPath);
    $clean = trim($clean, '/');
    if ($clean === '') {
        return $rootReal;
    }

    $parts = explode('/', $clean);
    $safeParts = [];
    foreach ($parts as $p) {
        if ($p === '' || $p === '.') continue;
        if ($p === '..') return null;
        $safeParts[] = $p;
    }

    $target = $rootReal . (empty($safeParts) ? '' : DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $safeParts));
    $parentReal = realpath(dirname($target));
    if ($parentReal === false) return null;

    $rootPrefix = rtrim($rootReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if ($parentReal !== $rootReal && strncmp($parentReal . DIRECTORY_SEPARATOR, $rootPrefix, strlen($rootPrefix)) !== 0) {
        return null;
    }

    if (file_exists($target)) {
        $targetReal = realpath($target);
        if ($targetReal === false) return null;
        if ($targetReal !== $rootReal && strncmp($targetReal . DIRECTORY_SEPARATOR, $rootPrefix, strlen($rootPrefix)) !== 0) {
            return null;
        }
        return $targetReal;
    }

    return $target;
}

function alicmsFmNormalizeRel(string $absPath, string $rootDir = __DIR__): string {
    $rootReal = realpath($rootDir);
    if ($rootReal === false) return '';
    if ($absPath === $rootReal) return '';
    $prefix = rtrim($rootReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (strncmp($absPath, $prefix, strlen($prefix)) === 0) {
        return str_replace('\\', '/', substr($absPath, strlen($prefix)));
    }
    return '';
}

function alicmsFmDeleteRecursive(string $path, string $rootDir = __DIR__): bool {
    $rootReal = realpath($rootDir);
    $targetReal = realpath($path);
    if ($rootReal === false || $targetReal === false || $targetReal === $rootReal) {
        return false;
    }
    $prefix = rtrim($rootReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (strncmp($targetReal, $prefix, strlen($prefix)) !== 0) {
        return false;
    }
    if (is_file($targetReal) || is_link($targetReal)) {
        return @unlink($targetReal);
    }
    if (is_dir($targetReal)) {
        $items = @scandir($targetReal);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') continue;
                alicmsFmDeleteRecursive($targetReal . DIRECTORY_SEPARATOR . $item, $rootReal);
            }
        }
        return @rmdir($targetReal);
    }
    return false;
}

function alicmsFmCopyRecursive(string $src, string $dst): bool {
    if (is_file($src)) {
        $parent = dirname($dst);
        if (!is_dir($parent)) {
            @mkdir($parent, 0755, true);
        }
        return @copy($src, $dst);
    }
    if (is_dir($src)) {
        if (!is_dir($dst)) {
            @mkdir($dst, 0755, true);
        }
        $items = @scandir($src);
        if (!is_array($items)) return false;
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') continue;
            if (!alicmsFmCopyRecursive($src . DIRECTORY_SEPARATOR . $item, $dst . DIRECTORY_SEPARATOR . $item)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

function alicmsFmAddDirToZip(ZipArchive $zip, string $dirPath, string $zipPrefix): void {
    $items = @scandir($dirPath);
    if (!is_array($items)) return;
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') continue;
        $full = $dirPath . DIRECTORY_SEPARATOR . $item;
        $local = ($zipPrefix !== '' ? $zipPrefix . '/' : '') . $item;
        if (is_dir($full)) {
            $zip->addEmptyDir($local);
            alicmsFmAddDirToZip($zip, $full, $local);
        } elseif (is_file($full)) {
            $zip->addFile($full, $local);
        }
    }
}

function alicmsFmIsEditableExt(string $ext): bool {
    $editable = [
        'php', 'html', 'htm', 'css', 'js', 'json', 'xml', 'svg',
        'txt', 'md', 'sql', 'ini', 'env', 'htaccess', 'yml', 'yaml', 'csv', 'log'
    ];
    return in_array(strtolower($ext), $editable, true);
}

function alicmsFmIsImageExt(string $ext): bool {
    return in_array(strtolower($ext), ['jpg', 'jpeg', 'png', 'gif', 'webp', 'ico', 'bmp'], true);
}


function alicmsFmIsBlockedUpload(string $relTargetDir, string $filename): bool {
    $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
    $cleanDir = trim(str_replace('\\', '/', $relTargetDir), '/');
    $dangerousExts = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'cgi', 'pl', 'sh', 'exe', 'bat', 'cmd', 'svg'];

    if ($cleanDir === 'uploads' || strncmp($cleanDir, 'uploads/', 8) === 0) {
        if (in_array($ext, $dangerousExts, true) || strtolower($filename) === '.htaccess') {
            return true;
        }
    }
    return false;
}


/**
 * =========================================================================
 * МОДУЛЬ ВОССТАНОВЛЕНИЯ ПАРОЛЕЙ, ОТПРАВКИ ПИСЕМ (PHP MAIL / SMTP)
 * И РЕЗЕРВНОГО МАСТЕР-КЛЮЧА АДМИНИСТРАТОРА (AliCMS v5.8.3)
 * =========================================================================
 */

function alicmsGetSiteBaseUrl(): string {
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
        || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);
    $scheme = $isHttps ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $scriptDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
    return $scheme . '://' . $host . ($scriptDir !== '' ? $scriptDir : '');
}

function alicmsGenerateMasterRecoveryKey(): string {
    $raw = strtoupper(bin2hex(random_bytes(16))); // 32 hex chars
    return 'ALICMS-' . implode('-', str_split($raw, 4));
}

function alicmsEnsureMasterRecoveryKey(PDO $pdo, array &$settings): ?string {
    $existingHash = trim((string)($settings['admin_master_key_hash'] ?? ''));
    if ($existingHash !== '') {
        return null;
    }
    $plainKey = alicmsGenerateMasterRecoveryKey();
    $hash = password_hash($plainKey, PASSWORD_DEFAULT);
    $hint = substr($plainKey, 0, 11) . '****-****-' . substr($plainKey, -4);
    $st = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
    $st->execute(['admin_master_key_hash', $hash]);
    $st->execute(['admin_master_key_hint', $hint]);
    $settings['admin_master_key_hash'] = $hash;
    $settings['admin_master_key_hint'] = $hint;
    return $plainKey;
}

function alicmsVerifyMasterRecoveryKey(string $inputKey, array $settings): bool {
    $hash = trim((string)($settings['admin_master_key_hash'] ?? ''));
    if ($hash === '') return false;
    $normalized = strtoupper(trim($inputKey));
    if ($normalized === '') return false;
    return password_verify($normalized, $hash);
}

/**
 * Отправка письма через встроенный PHP mail() (UTF-8 Base64) или прямой SMTP-сокет (STARTTLS / SSL / AUTH LOGIN)
 */
function alicmsSendEmail(array $settings, string $toEmail, string $subject, string $htmlBody, string $textBody = ''): array {
    $toEmail = trim($toEmail);
    if (!filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
        return ['ok' => false, 'error' => 'Некорректный Email получателя.'];
    }

    $driver   = ($settings['mail_driver'] ?? 'mail') === 'smtp' ? 'smtp' : 'mail';
    $host     = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $cleanHost = preg_replace('/:\d+$/', '', $host);
    if ($cleanHost === '' || $cleanHost === 'localhost' || filter_var($cleanHost, FILTER_VALIDATE_IP)) {
        $cleanHost = 'example.com';
    }

    $fromEmail = trim((string)($settings['mail_from_email'] ?? ''));
    if (!filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) {
        $smtpUser = trim((string)($settings['smtp_user'] ?? ''));
        $fromEmail = filter_var($smtpUser, FILTER_VALIDATE_EMAIL) ? $smtpUser : ('noreply@' . $cleanHost);
    }
    $fromName = trim((string)($settings['mail_from_name'] ?? ''));
    if ($fromName === '') {
        $fromName = trim((string)($settings['site_name'] ?? 'AliCMS'));
    }

    $encodedFromName = '=?UTF-8?B?' . base64_encode($fromName) . '?=';
    $encodedSubject  = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $boundary        = '=_AliCMS_' . bin2hex(random_bytes(12));

    if ($textBody === '') {
        $textBody = trim(html_entity_decode(strip_tags(str_replace(['<br>', '<br/>', '<br />', '</p>'], "\n", $htmlBody)), ENT_QUOTES, 'UTF-8'));
    }

    $headers = [
        'MIME-Version: 1.0',
        "From: {$encodedFromName} <{$fromEmail}>",
        "Reply-To: {$fromEmail}",
        'X-Mailer: AliCMS/5.8.3',
        "Content-Type: multipart/alternative; boundary=\"{$boundary}\"",
    ];

    $mimeBody  = "--{$boundary}\r\n";
    $mimeBody .= "Content-Type: text/plain; charset=UTF-8\r\n";
    $mimeBody .= "Content-Transfer-Encoding: base64\r\n\r\n";
    $mimeBody .= chunk_split(base64_encode($textBody)) . "\r\n";
    $mimeBody .= "--{$boundary}\r\n";
    $mimeBody .= "Content-Type: text/html; charset=UTF-8\r\n";
    $mimeBody .= "Content-Transfer-Encoding: base64\r\n\r\n";
    $mimeBody .= chunk_split(base64_encode($htmlBody)) . "\r\n";
    $mimeBody .= "--{$boundary}--\r\n";

    if ($driver === 'smtp') {
        $smtpHost = trim((string)($settings['smtp_host'] ?? ''));
        $smtpPort = max(1, min(65535, (int)($settings['smtp_port'] ?? 587)));
        $smtpEnc  = strtolower(trim((string)($settings['smtp_encryption'] ?? 'tls'))); // none | tls | ssl
        $smtpUser = trim((string)($settings['smtp_user'] ?? ''));
        $smtpPass = (string)($settings['smtp_pass'] ?? '');

        if ($smtpHost === '') {
            return ['ok' => false, 'error' => 'SMTP-сервер не настроен в панели безопасности.'];
        }

        return alicmsSmtpSocketSend(
            $smtpHost,
            $smtpPort,
            $smtpEnc,
            $smtpUser,
            $smtpPass,
            $fromEmail,
            $toEmail,
            $encodedSubject,
            implode("\r\n", $headers),
            $mimeBody
        );
    }

    // Встроенный PHP mail() с корректными заголовками UTF-8
    $sent = @mail($toEmail, $encodedSubject, $mimeBody, implode("\r\n", $headers));
    if (!$sent) {
        return ['ok' => false, 'error' => 'Функция PHP mail() вернула ошибку (почтовый агент на сервере не настроен).'];
    }
    return ['ok' => true, 'error' => ''];
}

function alicmsSmtpReadResponse($socket): array {
    $resp = '';
    $code = 0;
    while (!feof($socket)) {
        $line = @fgets($socket, 1024);
        if ($line === false) break;
        $resp .= $line;
        if (preg_match('/^(\d{3})([\s-])/', $line, $m)) {
            $code = (int)$m[1];
            if ($m[2] === ' ') break;
        } else {
            break;
        }
    }
    return [$code, trim($resp)];
}

function alicmsSmtpCommand($socket, string $cmd, array $expectedCodes): array {
    @fwrite($socket, $cmd . "\r\n");
    [$code, $resp] = alicmsSmtpReadResponse($socket);
    if (!in_array($code, $expectedCodes, true)) {
        return [false, "SMTP ошибка ({$code}): {$resp}"];
    }
    return [true, $resp];
}

function alicmsSmtpSocketSend(
    string $host,
    int $port,
    string $encryption,
    string $user,
    string $pass,
    string $fromEmail,
    string $toEmail,
    string $encodedSubject,
    string $rawHeaders,
    string $mimeBody
): array {
    $remote = ($encryption === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port;
    $ctx = stream_context_create([
        'ssl' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
        ]
    ]);

    $socket = @stream_socket_client($remote, $errno, $errstr, 12, STREAM_CLIENT_CONNECT, $ctx);
    if (!$socket) {
        return ['ok' => false, 'error' => "Не удалось подключиться к SMTP {$host}:{$port} ({$errstr})"];
    }
    stream_set_timeout($socket, 12);

    [$code, $greet] = alicmsSmtpReadResponse($socket);
    if ($code !== 220) {
        @fclose($socket);
        return ['ok' => false, 'error' => "Некорректное приветствие SMTP: {$greet}"];
    }

    $ehloHost = preg_replace('/[^a-zA-Z0-9.-]/', '', $_SERVER['HTTP_HOST'] ?? 'localhost') ?: 'localhost';
    [$ok, $msg] = alicmsSmtpCommand($socket, "EHLO {$ehloHost}", [250]);
    if (!$ok) {
        [$ok, $msg] = alicmsSmtpCommand($socket, "HELO {$ehloHost}", [250]);
        if (!$ok) {
            @fclose($socket);
            return ['ok' => false, 'error' => $msg];
        }
    }

    if ($encryption === 'tls') {
        [$ok, $msg] = alicmsSmtpCommand($socket, "STARTTLS", [220]);
        if (!$ok) {
            @fclose($socket);
            return ['ok' => false, 'error' => $msg];
        }
        $cryptoOk = @stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        if (!$cryptoOk) {
            @fclose($socket);
            return ['ok' => false, 'error' => 'Не удалось активировать TLS-шифрование на SMTP-соединении.'];
        }
        [$ok, $msg] = alicmsSmtpCommand($socket, "EHLO {$ehloHost}", [250]);
        if (!$ok) {
            @fclose($socket);
            return ['ok' => false, 'error' => $msg];
        }
    }

    if ($user !== '') {
        [$ok, $msg] = alicmsSmtpCommand($socket, "AUTH LOGIN", [334]);
        if (!$ok) {
            @fclose($socket);
            return ['ok' => false, 'error' => $msg];
        }
        [$ok, $msg] = alicmsSmtpCommand($socket, base64_encode($user), [334]);
        if (!$ok) {
            @fclose($socket);
            return ['ok' => false, 'error' => $msg];
        }
        [$ok, $msg] = alicmsSmtpCommand($socket, base64_encode($pass), [235]);
        if (!$ok) {
            @fclose($socket);
            return ['ok' => false, 'error' => $msg];
        }
    }

    [$ok, $msg] = alicmsSmtpCommand($socket, "MAIL FROM:<{$fromEmail}>", [250]);
    if (!$ok) {
        @fclose($socket);
        return ['ok' => false, 'error' => $msg];
    }

    [$ok, $msg] = alicmsSmtpCommand($socket, "RCPT TO:<{$toEmail}>", [250, 251]);
    if (!$ok) {
        @fclose($socket);
        return ['ok' => false, 'error' => $msg];
    }

    [$ok, $msg] = alicmsSmtpCommand($socket, "DATA", [354]);
    if (!$ok) {
        @fclose($socket);
        return ['ok' => false, 'error' => $msg];
    }

    $dataPayload  = "To: <{$toEmail}>\r\n";
    $dataPayload .= "Subject: {$encodedSubject}\r\n";
    $dataPayload .= $rawHeaders . "\r\n\r\n";
    $dataPayload .= preg_replace('/^\./m', '..', $mimeBody) . "\r\n.";

    [$ok, $msg] = alicmsSmtpCommand($socket, $dataPayload, [250]);
    @fwrite($socket, "QUIT\r\n");
    @fclose($socket);

    if (!$ok) {
        return ['ok' => false, 'error' => $msg];
    }
    return ['ok' => true, 'error' => ''];
}

/**
 * Создание одноразового токена сброса пароля (срок действия 30 минут, защита от спама/перебора)
 */
function alicmsCreatePasswordResetToken(PDO $pdo, string $email, string $scope = 'customer'): array {
    alicmsEnsureCoreSchema($pdo);
    $email = mb_strtolower(trim($email));
    $scope = ($scope === 'admin') ? 'admin' : 'customer';
    $ip    = alicmsGetClientIp();

    // Очистка просроченных и старых записей
    try {
        $pdo->exec("DELETE FROM password_resets WHERE expires_at < DATE_SUB(NOW(), INTERVAL 24 HOUR)");
    } catch (Throwable $e) {}

    // Защита от перебора/флуда запросов сброса: не более 5 запросов за 15 минут с одного IP или на один Email
    $stIp = $pdo->prepare("SELECT COUNT(*) FROM password_resets WHERE ip_address = ? AND created_at >= DATE_SUB(NOW(), INTERVAL 15 MINUTE)");
    $stIp->execute([$ip]);
    if ((int)$stIp->fetchColumn() >= 5) {
        return ['ok' => false, 'rate_limited' => true, 'error' => 'Слишком много запросов на восстановление пароля. Повторите через 15 минут.'];
    }

    $stEm = $pdo->prepare("SELECT COUNT(*) FROM password_resets WHERE email = ? AND scope = ? AND created_at >= DATE_SUB(NOW(), INTERVAL 15 MINUTE)");
    $stEm->execute([$email, $scope]);
    if ((int)$stEm->fetchColumn() >= 3) {
        return ['ok' => false, 'rate_limited' => true, 'error' => 'Запрос уже отправлялся недавно. Проверьте почту или повторите через 15 минут.'];
    }

    if ($scope === 'admin') {
        $uStmt = $pdo->prepare("SELECT id, name, email FROM users WHERE LOWER(email) = ? AND role = 'admin' LIMIT 1");
    } else {
        $uStmt = $pdo->prepare("SELECT id, name, email FROM users WHERE LOWER(email) = ? LIMIT 1");
    }
    $uStmt->execute([$email]);
    $user = $uStmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        // Не раскрываем факт существования email при стандартной проверке, но возвращаем user_found=false
        return ['ok' => true, 'user_found' => false];
    }

    // Деактивируем предыдущие неиспользованные токены пользователя в этом контуре
    $pdo->prepare("UPDATE password_resets SET used_at = NOW() WHERE user_id = ? AND scope = ? AND used_at IS NULL")
        ->execute([(int)$user['id'], $scope]);

    $rawToken  = bin2hex(random_bytes(32)); // 64 hex символа (256 бит энтропии)
    $tokenHash = hash('sha256', $rawToken);

    $ins = $pdo->prepare("
        INSERT INTO password_resets (user_id, email, scope, token_hash, ip_address, attempts, expires_at)
        VALUES (?, ?, ?, ?, ?, 0, DATE_ADD(NOW(), INTERVAL 30 MINUTE))
    ");
    $ins->execute([(int)$user['id'], $user['email'], $scope, $tokenHash, $ip]);

    return [
        'ok'         => true,
        'user_found' => true,
        'user'       => $user,
        'raw_token'  => $rawToken,
        'expires_in' => 30,
    ];
}

/**
 * Проверка токена сброса пароля с защитой от перебора (максимум 5 попыток)
 */
function alicmsValidatePasswordResetToken(PDO $pdo, string $rawToken, string $scope = 'customer', bool $incrementAttempt = false): array {
    alicmsEnsureCoreSchema($pdo);
    $scope = ($scope === 'admin') ? 'admin' : 'customer';
    $cleanToken = trim($rawToken);

    if (!preg_match('/^[a-f0-9]{64}$/i', $cleanToken)) {
        return ['valid' => false, 'error' => 'Недействительная ссылка восстановления пароля.'];
    }

    $tokenHash = hash('sha256', strtolower($cleanToken));
    $st = $pdo->prepare("SELECT * FROM password_resets WHERE token_hash = ? AND scope = ? LIMIT 1");
    $st->execute([$tokenHash, $scope]);
    $row = $st->fetch(PDO::FETCH_ASSOC);

    if (!$row) {
        return ['valid' => false, 'error' => 'Токен восстановления не найден или недействителен.'];
    }
    if (!empty($row['used_at'])) {
        return ['valid' => false, 'error' => 'Эта ссылка восстановления уже была использована. Запросите новую.'];
    }
    if ((int)$row['attempts'] >= 5) {
        return ['valid' => false, 'error' => 'Превышено количество попыток проверки токена. Запросите новую ссылку.'];
    }
    if (strtotime((string)$row['expires_at']) <= time()) {
        return ['valid' => false, 'error' => 'Срок действия ссылки восстановления (30 минут) истёк. Запросите новую.'];
    }

    if ($incrementAttempt) {
        $pdo->prepare("UPDATE password_resets SET attempts = attempts + 1 WHERE id = ?")->execute([(int)$row['id']]);
    }

    return ['valid' => true, 'reset_row' => $row];
}

/**
 * Применение нового пароля по валидному токену (одноразовое гашение токена)
 */
function alicmsCompletePasswordReset(PDO $pdo, string $rawToken, string $newPassword, string $scope = 'customer'): array {
    if (strlen($newPassword) < 6) {
        return ['ok' => false, 'error' => 'Новый пароль должен содержать минимум 6 символов.'];
    }

    $check = alicmsValidatePasswordResetToken($pdo, $rawToken, $scope, true);
    if (empty($check['valid'])) {
        return ['ok' => false, 'error' => $check['error'] ?? 'Недействительный токен.'];
    }

    $row = $check['reset_row'];
    $newHash = password_hash($newPassword, PASSWORD_DEFAULT);

    $pdo->beginTransaction();
    try {
        $pdo->prepare("UPDATE users SET password_hash = ? WHERE id = ?")->execute([$newHash, (int)$row['user_id']]);
        $pdo->prepare("UPDATE password_resets SET used_at = NOW() WHERE user_id = ? AND scope = ? AND used_at IS NULL")
            ->execute([(int)$row['user_id'], $scope]);
        $pdo->commit();
        return ['ok' => true, 'user_id' => (int)$row['user_id']];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        return ['ok' => false, 'error' => 'Ошибка обновления пароля в базе данных.'];
    }
}
