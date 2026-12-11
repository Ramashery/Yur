<?php
// admin.php — Панель управления AliCMS v5.8.3 (Конструктор страниц, темы, медиафайлы, категории с фото, оплата TBC/BOG/Онлайн/IBAN/COD)
session_start();
if (!file_exists(__DIR__ . '/config.php')) {
    header('Location: install.php');
    exit;
}
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/i18n_engine.php';
require_once __DIR__ . '/themes.php';
require_once __DIR__ . '/security_core.php';

$pdo = new PDO("mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4", DB_USER, DB_PASS, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
]);

if (isset($_SESSION['admin_user']) && !is_array($_SESSION['admin_user'])) {
    unset($_SESSION['admin_user']);
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

if (isset($_GET['logout'])) {
    unset($_SESSION['admin_user']);
    header('Location: admin.php');
    exit;
}

$loginError = '';
$loginNotice = '';
$notice = '';
$errorNotice = '';
$_SESSION['login_attempts'] = $_SESSION['login_attempts'] ?? 0;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['admin_login'])) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf'] ?? '')) {
        $loginError = t('Ошибка безопасности CSRF. Обновите страницу.');
    } elseif ($_SESSION['login_attempts'] >= 5) {
        $loginError = t('Слишком много неудачных попыток. Повторите позже.');
    } else {
        $email = trim($_POST['email'] ?? '');
        $pass  = $_POST['password'] ?? '';
        $stmt = $pdo->prepare("SELECT * FROM users WHERE email = ? AND role = 'admin' LIMIT 1");
        $stmt->execute([$email]);
        $admin = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($admin && password_verify($pass, $admin['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['login_attempts'] = 0;
            $_SESSION['admin_user'] = [
                'id'    => $admin['id'],
                'name'  => $admin['name'],
                'email' => $admin['email'],
                'role'  => 'admin'
            ];
            header('Location: admin.php');
            exit;
        } else {
            $_SESSION['login_attempts']++;
            $loginError = t('Неверный логин или пароль администратора.');
        }
    }
}

// Запрос ссылки сброса пароля администратора на Email (v5.8.3)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['admin_forgot_request'])) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf'] ?? '')) {
        $loginError = t('Ошибка безопасности CSRF. Обновите страницу.');
    } else {
        $recEmail = trim($_POST['recovery_email'] ?? '');
        if (!filter_var($recEmail, FILTER_VALIDATE_EMAIL)) {
            $loginError = 'Укажите корректный Email администратора.';
        } else {
            $tmpSet = [];
            try {
                alicmsEnsureCoreSchema($pdo);
                foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $r) {
                    $tmpSet[$r['setting_key']] = $r['setting_val'];
                }
            } catch (Throwable $e) {}
            $resTok = alicmsCreatePasswordResetToken($pdo, $recEmail, 'admin');
            if (!empty($resTok['rate_limited'])) {
                $loginError = $resTok['error'];
            } else {
                if (!empty($resTok['user_found'])) {
                    $resetLink = alicmsGetSiteBaseUrl() . '/admin.php?reset_token=' . urlencode($resTok['raw_token']);
                    $siteTitle = htmlspecialchars($tmpSet['site_name'] ?? 'AliCMS');
                    $htmlBody = "<div style='font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:20px;border:1px solid #eee;border-radius:10px;'>"
                              . "<h2 style='color:#d93025;margin-top:0;'>{$siteTitle} — Восстановление доступа администратора</h2>"
                              . "<p>Поступил запрос на сброс пароля для учётной записи администратора <b>" . htmlspecialchars($resTok['user']['email']) . "</b>.</p>"
                              . "<p><a href='" . htmlspecialchars($resetLink) . "' style='display:inline-block;padding:12px 24px;background:#d93025;color:#fff;text-decoration:none;border-radius:24px;font-weight:bold;'>Задать новый пароль</a></p>"
                              . "<p style='font-size:12px;color:#666;'>Ссылка действительна 30 минут и сработает только один раз. Если вы не запрашивали сброс, проигнорируйте это письмо.</p>"
                              . "</div>";
                    $mailRes = alicmsSendEmail($tmpSet, $resTok['user']['email'], ($tmpSet['site_name'] ?? 'AliCMS') . ': Восстановление пароля администратора', $htmlBody);
                    if (!$mailRes['ok']) {
                        $loginError = 'Не удалось отправить письмо: ' . $mailRes['error'] . ' Вы можете воспользоваться резервным мастер-ключом восстановления.';
                    } else {
                        $loginNotice = 'Если указанный Email зарегистрирован за администратором, инструкция по сбросу пароля отправлена на почту (срок действия ссылки — 30 минут).';
                    }
                } else {
                    $loginNotice = 'Если указанный Email зарегистрирован за администратором, инструкция по сбросу пароля отправлена на почту (срок действия ссылки — 30 минут).';
                }
            }
        }
    }
}

// Установка нового пароля администратора по одноразовому токену из письма (v5.8.3)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['admin_reset_confirm'])) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf'] ?? '')) {
        $loginError = t('Ошибка безопасности CSRF. Обновите страницу.');
    } else {
        $tok = trim($_POST['reset_token'] ?? '');
        $p1  = (string)($_POST['new_password'] ?? '');
        $p2  = (string)($_POST['new_password_confirm'] ?? '');
        if ($p1 !== $p2) {
            $loginError = 'Введённые пароли не совпадают.';
        } else {
            $done = alicmsCompletePasswordReset($pdo, $tok, $p1, 'admin');
            if (!empty($done['ok'])) {
                $_SESSION['login_attempts'] = 0;
                $loginNotice = 'Пароль администратора успешно обновлён! Теперь войдите с новым паролем.';
            } else {
                $loginError = $done['error'] ?? 'Ошибка сброса пароля.';
            }
        }
    }
}

// Сброс пароля администратора по резервному мастер-ключу (v5.8.3)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['admin_master_reset'])) {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf'] ?? '')) {
        $loginError = t('Ошибка безопасности CSRF. Обновите страницу.');
    } elseif ($_SESSION['login_attempts'] >= 5) {
        $loginError = t('Слишком много неудачных попыток. Повторите позже.');
    } else {
        $mEmail = trim($_POST['master_email'] ?? '');
        $mKey   = trim($_POST['master_key'] ?? '');
        $p1     = (string)($_POST['master_new_password'] ?? '');
        $p2     = (string)($_POST['master_new_password_confirm'] ?? '');
        $tmpSet = [];
        try {
            alicmsEnsureCoreSchema($pdo);
            foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $r) {
                $tmpSet[$r['setting_key']] = $r['setting_val'];
            }
        } catch (Throwable $e) {}

        if (strlen($p1) < 6 || $p1 !== $p2) {
            $loginError = 'Пароль должен быть не короче 6 символов и совпадать с подтверждением.';
        } elseif (!alicmsVerifyMasterRecoveryKey($mKey, $tmpSet)) {
            $_SESSION['login_attempts']++;
            $loginError = 'Неверный резервный мастер-ключ администратора.';
        } else {
            $stAdm = $pdo->prepare("SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND role = 'admin' LIMIT 1");
            $stAdm->execute([$mEmail]);
            $admRow = $stAdm->fetch(PDO::FETCH_ASSOC);
            if (!$admRow) {
                $_SESSION['login_attempts']++;
                $loginError = 'Администратор с указанным Email не найден.';
            } else {
                $newHash = password_hash($p1, PASSWORD_DEFAULT);
                $pdo->prepare("UPDATE users SET password_hash = ? WHERE id = ?")->execute([$newHash, (int)$admRow['id']]);
                $_SESSION['login_attempts'] = 0;
                $loginNotice = 'Пароль администратора успешно сброшен с помощью мастер-ключа! Войдите с новым паролем.';
            }
        }
    }
}

$settings = [];
try {
    alicmsEnsureCoreSchema($pdo);
    foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $row) {
        $settings[$row['setting_key']] = $row['setting_val'];
    }
} catch (Throwable $e) {}
alicmsSecurityFirewall($pdo, $settings, true);
alicmsRunScheduledBackup($pdo, $settings, __DIR__);

$isAdminLoggedIn = is_array($_SESSION['admin_user'] ?? null) && (($_SESSION['admin_user']['role'] ?? '') === 'admin');
$themes = getColorThemes($settings);
$tab = $_GET['tab'] ?? 'builder';

// Скачивание файла резервной копии с сервера (только для авторизованного администратора)
if ($isAdminLoggedIn && isset($_GET['download_backup'])) {
    $dlName = basename((string)$_GET['download_backup']);
    if ($dlName !== '' && strtolower(pathinfo($dlName, PATHINFO_EXTENSION)) === 'zip') {
        $dlPath = alicmsGetBackupDir(__DIR__) . DIRECTORY_SEPARATOR . $dlName;
        if (is_file($dlPath)) {
            header('Content-Type: application/zip');
            header('Content-Disposition: attachment; filename="' . $dlName . '"');
            header('Content-Length: ' . filesize($dlPath));
            header('Cache-Control: no-store, no-cache, must-revalidate');
            readfile($dlPath);
            exit;
        }
    }
    $errorNotice = 'Файл резервной копии не найден на сервере.';
}

// Скачивание произвольного файла из Файлового менеджера (только для авторизованного администратора)
if ($isAdminLoggedIn && isset($_GET['fm_download'])) {
    $fmRel = (string)$_GET['fm_download'];
    $fmAbs = alicmsFmResolvePath($fmRel, __DIR__);
    if ($fmAbs !== null && is_file($fmAbs)) {
        $dlFileName = basename($fmAbs);
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . str_replace('"', '_', $dlFileName) . '"');
        header('Content-Length: ' . filesize($fmAbs));
        header('Cache-Control: no-store, no-cache, must-revalidate');
        readfile($fmAbs);
        exit;
    }
    $errorNotice = 'Файл для скачивания не найден.';
}

// Вспомогательная функция автозаполнения переводов на 4 языка из любого введённого языка
function buildMultilangValues(string $rawText, PDO $pdo): array {
    return [
        'ru' => t($rawText, 'ru', $pdo),
        'en' => t($rawText, 'en', $pdo),
        'ka' => t($rawText, 'ka', $pdo),
        'uk' => t($rawText, 'uk', $pdo),
    ];
}

if ($isAdminLoggedIn && $_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf_token'], $_POST['csrf'] ?? '')) {
        die('CSRF security error');
    }

    // 0.2 Визуальный конструктор: сохранение порядка перетаскивания (Drag-and-Drop) блоков страниц, шапки и подвала
    // 0.1.5 Быстрое изменение количества горизонтальных блоков шапки и автоматической вертикальной симметрии из визуального редактора
    if (isset($_POST['save_header_row_layout'])) {
        $hCols = max(0, min(8, (int)($_POST['header_cols_count'] ?? 0)));
        $hAutoV = isset($_POST['header_auto_vertical']) ? '1' : '0';
        $hHeight = max(64, min(320, (int)($_POST['header_height_px'] ?? 132)));

        $allHdr = $pdo->query("SELECT id, col_width, is_active FROM layout_blocks WHERE area = 'header' ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
        if ($hCols > 0 && !empty($allHdr)) {
            $perBlockW = max(1, (int)floor(12 / min($hCols, count($allHdr))));
            $upHdr = $pdo->prepare("UPDATE layout_blocks SET is_active = ?, col_width = ? WHERE id = ?");
            foreach ($allHdr as $idx => $hItem) {
                if ($idx < $hCols) {
                    $upHdr->execute([1, $perBlockW, $hItem['id']]);
                } else {
                    $upHdr->execute([0, (int)$hItem['col_width'], $hItem['id']]);
                }
            }
        } elseif ($hCols === 0 && !empty($allHdr)) {
            $cntAll = count($allHdr);
            $perBlockW = max(1, (int)floor(12 / $cntAll));
            $upHdr = $pdo->prepare("UPDATE layout_blocks SET is_active = 1, col_width = ? WHERE id = ?");
            foreach ($allHdr as $hItem) {
                $upHdr->execute([$perBlockW, $hItem['id']]);
            }
        }

        $stSet = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $stSet->execute(['header_cols_count', (string)$hCols]);
        $stSet->execute(['header_auto_vertical', $hAutoV]);
        $stSet->execute(['header_height_px', (string)$hHeight]);
        $notice = 'Однострочная сетка шапки и автоматические вертикальные размеры блоков обновлены!';
    }

    if (isset($_POST['save_visual_order'])) {
        $zone = $_POST['zone'] ?? 'page';
        $orderedIds = array_filter(array_map('intval', explode(',', $_POST['ordered_ids'] ?? '')));
        if ($zone === 'page' || $zone === 'page_main') {
            $st = $pdo->prepare("UPDATE page_blocks SET sort_order = ? WHERE id = ?");
            foreach ($orderedIds as $idx => $bid) {
                $st->execute([$idx + 1, $bid]);
            }
        } elseif ($zone === 'page_left' || $zone === 'page_right') {
            $targetSide = ($zone === 'page_right') ? 'right' : 'left';
            $st = $pdo->prepare("UPDATE page_blocks SET sort_order = ?, side_pos = ?, col_width = IF(col_width > 5 OR col_width = 0, 3, col_width) WHERE id = ?");
            foreach ($orderedIds as $idx => $bid) {
                $st->execute([$idx + 1, $targetSide, $bid]);
            }
        } elseif ($zone === 'header' || $zone === 'footer') {
            $st = $pdo->prepare("UPDATE layout_blocks SET sort_order = ? WHERE id = ?");
            foreach ($orderedIds as $idx => $lid) {
                $st->execute([$idx + 1, $lid]);
            }
        }
        if (!empty($_POST['ajax'])) {
            header('Content-Type: application/json');
            echo json_encode(['ok' => true]);
            exit;
        }
        $notice = 'Новый порядок блоков после перетаскивания сохранён!';
    }

    // 0.3 Визуальный редактор: обновление одного блока шапки или подвала (тексты на 4 языках, ширина 1..12, активность)
    if (isset($_POST['update_single_layout_block'])) {
        $lid = (int)($_POST['layout_block_id'] ?? 0);
        $cw = max(1, min(12, (int)($_POST['col_width'] ?? 4)));
        $ac = isset($_POST['is_active']) ? 1 : 0;
        $pdo->prepare("
            UPDATE layout_blocks SET
                col_width=?, is_active=?,
                title_ru=?, title_en=?, title_ka=?, title_uk=?,
                content_ru=?, content_en=?, content_ka=?, content_uk=?
            WHERE id=?
        ")->execute([
            $cw, $ac,
            trim($_POST['title_ru'] ?? ''), trim($_POST['title_en'] ?? ''), trim($_POST['title_ka'] ?? ''), trim($_POST['title_uk'] ?? ''),
            trim($_POST['content_ru'] ?? ''), trim($_POST['content_en'] ?? ''), trim($_POST['content_ka'] ?? ''), trim($_POST['content_uk'] ?? ''),
            $lid
        ]);
        $notice = 'Блок шапки/подвала обновлён в визуальном редакторе!';
    }

    // 0. Сохранение конструктора Шапки (Header), Подвала (Footer), Логотипов и Соцсетей
    if (isset($_POST['save_header_footer'])) {
        $validWidths = ['inherit', '1140px', '1320px', '1560px', '1760px', '100%'];
        $hdrW = in_array($_POST['header_width'] ?? 'inherit', $validWidths, true) ? $_POST['header_width'] : 'inherit';
        $ftrW = in_array($_POST['footer_width'] ?? 'inherit', $validWidths, true) ? $_POST['footer_width'] : 'inherit';
        $langBtnSz = in_array($_POST['header_lang_btn_size'] ?? 'sm', ['xs', 'sm', 'md', 'lg', 'xl'], true) ? $_POST['header_lang_btn_size'] : 'sm';

        $hdrColsCnt = max(0, min(8, (int)($_POST['header_cols_count'] ?? 0)));
        $hfSettings = [
            'header_width' => $hdrW,
            'footer_width' => $ftrW,
            'grid_auto_balance' => isset($_POST['grid_auto_balance']) ? '1' : '0',
            'header_cols_count' => (string)$hdrColsCnt,
            'header_auto_vertical' => isset($_POST['header_auto_vertical']) ? '1' : '0',
            'header_height_px' => (string)max(64, min(320, (int)($_POST['header_height_px'] ?? 132))),
            'header_menu_page_ids' => implode(',', array_map('intval', $_POST['menu_page_ids'] ?? [])),
            'header_logo_url' => trim($_POST['header_logo_url'] ?? ''),
            'header_logo_height' => (string)max(24, min(110, (int)($_POST['header_logo_height'] ?? 42))),
            'header_topbar_enabled' => isset($_POST['header_topbar_enabled']) ? '1' : '0',
            'header_topbar_ru' => trim($_POST['header_topbar_ru'] ?? ''),
            'header_topbar_en' => trim($_POST['header_topbar_en'] ?? ''),
            'header_topbar_ka' => trim($_POST['header_topbar_ka'] ?? ''),
            'header_topbar_uk' => trim($_POST['header_topbar_uk'] ?? ''),
            'header_phone' => trim($_POST['header_phone'] ?? ''),
            'header_show_socials' => isset($_POST['header_show_socials']) ? '1' : '0',
            'header_lang_codes' => implode(',', array_intersect(['ru','en','ka','uk'], $_POST['header_lang_codes'] ?? ['ru'])) ?: 'ru',
            'header_lang_style' => in_array($_POST['header_lang_style'] ?? 'buttons', ['buttons','pills','dropdown'], true) ? $_POST['header_lang_style'] : 'buttons',
            'header_lang_btn_size' => $langBtnSz,
            'header_lang_align' => in_array($_POST['header_lang_align'] ?? 'end', ['start','center','end'], true) ? $_POST['header_lang_align'] : 'end',
            'header_lang_show_flag' => isset($_POST['header_lang_show_flag']) ? '1' : '0',

            'footer_logo_url' => trim($_POST['footer_logo_url'] ?? ''),
            'footer_logo_height' => (string)max(24, min(120, (int)($_POST['footer_logo_height'] ?? 44))),
            'footer_about_ru' => trim($_POST['footer_about_ru'] ?? ''),
            'footer_about_en' => trim($_POST['footer_about_en'] ?? ''),
            'footer_about_ka' => trim($_POST['footer_about_ka'] ?? ''),
            'footer_about_uk' => trim($_POST['footer_about_uk'] ?? ''),
            'footer_contacts_ru' => trim($_POST['footer_contacts_ru'] ?? ''),
            'footer_contacts_en' => trim($_POST['footer_contacts_en'] ?? ''),
            'footer_contacts_ka' => trim($_POST['footer_contacts_ka'] ?? ''),
            'footer_contacts_uk' => trim($_POST['footer_contacts_uk'] ?? ''),
            'footer_copyright_ru' => trim($_POST['footer_copyright_ru'] ?? ''),
            'footer_copyright_en' => trim($_POST['footer_copyright_en'] ?? ''),
            'footer_copyright_ka' => trim($_POST['footer_copyright_ka'] ?? ''),
            'footer_copyright_uk' => trim($_POST['footer_copyright_uk'] ?? ''),
            'footer_show_socials' => isset($_POST['footer_show_socials']) ? '1' : '0',
            'footer_show_payments' => isset($_POST['footer_show_payments']) ? '1' : '0',
        ];

        // Обработка ярлыков социальных сетей
        $socNames = $_POST['soc_name'] ?? [];
        $socIcons = $_POST['soc_icon'] ?? [];
        $socUrls  = $_POST['soc_url'] ?? [];
        $socColors = $_POST['soc_color'] ?? [];
        $socials = [];
        for ($i = 0; $i < count($socNames); $i++) {
            $sName = trim($socNames[$i] ?? '');
            $sUrl  = trim($socUrls[$i] ?? '');
            if ($sName !== '' && $sUrl !== '') {
                $socials[] = [
                    'name' => $sName,
                    'icon' => trim($socIcons[$i] ?? 'bi-link-45deg'),
                    'url'  => $sUrl,
                    'color' => trim($socColors[$i] ?? '#ff4747'),
                ];
            }
        }
        $hfSettings['social_links_json'] = json_encode($socials, JSON_UNESCAPED_UNICODE);

        // Быстрая загрузка нового файла логотипа шапки или подвала прямо из конструктора
        $uploadDir = __DIR__ . '/uploads';
        if (!is_dir($uploadDir)) {
            @mkdir($uploadDir, 0775, true);
        }
        foreach (['header_logo_file' => 'header_logo_url', 'footer_logo_file' => 'footer_logo_url'] as $fileKey => $settingKey) {
            if (!empty($_FILES[$fileKey]['name']) && $_FILES[$fileKey]['error'] === UPLOAD_ERR_OK) {
                $origName = basename($_FILES[$fileKey]['name']);
                $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
                if (in_array($ext, ['jpg', 'jpeg', 'png', 'webp', 'gif', 'svg'], true)) {
                    $safeName = 'logo_' . date('Ymd_His_') . bin2hex(random_bytes(3)) . '.' . $ext;
                    if (move_uploaded_file($_FILES[$fileKey]['tmp_name'], $uploadDir . '/' . $safeName)) {
                        $relPath = 'uploads/' . $safeName;
                        $hfSettings[$settingKey] = $relPath;
                        $pdo->prepare("INSERT INTO media_files (file_name, file_path, file_type, file_size) VALUES (?, ?, ?, ?)")
                            ->execute([$origName, $relPath, $ext, (int)$_FILES[$fileKey]['size']]);
                    }
                }
            }
        }

        $stmt = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        foreach ($hfSettings as $k => $v) {
            $stmt->execute([$k, $v]);
        }
        $notice = 'Настройки шапки, подвала, логотипов и ярлыков социальных сетей сохранены!';
    }

    // 0.1 Управление блоками конструктора Шапки и Подвала (добавление, изменение размера col_width 1..12, удаление)
    if (isset($_POST['add_layout_block'])) {
        $area = in_array($_POST['area'] ?? '', ['header', 'footer'], true) ? $_POST['area'] : 'header';
        $bType = $_POST['block_type'] ?? 'custom_text';
        $colW = max(0, min(12, (int)($_POST['col_width'] ?? 4)));
        $rawTitle = trim($_POST['block_title'] ?? '');
        $rawContent = trim($_POST['block_content'] ?? '');
        $sort = (int)($_POST['sort_order'] ?? 10);
        $trT = $rawTitle !== '' ? buildMultilangValues($rawTitle, $pdo) : ['ru'=>'','en'=>'','ka'=>'','uk'=>''];
        $trC = $rawContent !== '' ? buildMultilangValues($rawContent, $pdo) : ['ru'=>'','en'=>'','ka'=>'','uk'=>''];
        $pdo->prepare("INSERT INTO layout_blocks (area, block_type, col_width, title_ru, title_en, title_ka, title_uk, content_ru, content_en, content_ka, content_uk, sort_order, is_active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)")
            ->execute([$area, $bType, $colW, $trT['ru'], $trT['en'], $trT['ka'], $trT['uk'], $trC['ru'], $trC['en'], $trC['ka'], $trC['uk'], $sort]);
        $notice = 'Новый блок добавлен в ' . ($area === 'header' ? 'шапку' : 'подвал') . ' сайта!';
    }
    if (isset($_POST['save_layout_blocks'])) {
        $ids = $_POST['lb_id'] ?? [];
        $widths = $_POST['lb_col_width'] ?? [];
        $sorts = $_POST['lb_sort'] ?? [];
        $titles = $_POST['lb_title_ru'] ?? [];
        $actives = $_POST['lb_active'] ?? [];
        $upStmt = $pdo->prepare("UPDATE layout_blocks SET col_width = ?, sort_order = ?, title_ru = ?, is_active = ? WHERE id = ?");
        foreach ($ids as $idx => $idVal) {
            $lid = (int)$idVal;
            $cw = max(1, min(12, (int)($widths[$idx] ?? 4)));
            $so = (int)($sorts[$idx] ?? 0);
            $tt = trim($titles[$idx] ?? '');
            $ac = isset($actives[$lid]) ? 1 : 0;
            $upStmt->execute([$cw, $so, $tt, $ac, $lid]);
        }
        $notice = 'Размеры и порядок блоков шапки и подвала обновлены!';
    }
    if (isset($_POST['delete_layout_block'])) {
        $lid = (int)($_POST['layout_block_id'] ?? 0);
        $pdo->prepare("DELETE FROM layout_blocks WHERE id = ?")->execute([$lid]);
        $notice = 'Блок удалён из макета.';
    }

    // 1. Сохранение дизайна, темы, сетки и ширины
    if (isset($_POST['save_design'])) {
        $cols = max(0, min(7, (int)($_POST['grid_cols'] ?? 4)));
        $cw = in_array($_POST['container_width'] ?? '1320px', ['1140px','1320px','1560px','100%']) ? $_POST['container_width'] : '1320px';
        $themeKey = array_key_exists($_POST['color_theme'] ?? '', $themes) ? $_POST['color_theme'] : 'ali-red';
        $siteName = trim($_POST['site_name'] ?? 'AliCMS');

        $sanitizeHex = function($val, $fallback) {
            return preg_match('/^#[0-9a-fA-F]{6}$/', trim((string)$val)) ? strtolower(trim((string)$val)) : $fallback;
        };
        $cPrimary   = $sanitizeHex($_POST['custom_primary'] ?? '', '#ff4747');
        $cSecondary = $sanitizeHex($_POST['custom_secondary'] ?? '', '#ff6a00');
        $cAccent    = $sanitizeHex($_POST['custom_accent'] ?? '', '#ffd000');
        $cBg        = $sanitizeHex($_POST['custom_bg'] ?? '', '#f4f4f4');
        $cSurface   = $sanitizeHex($_POST['custom_surface'] ?? '', '#ffffff');
        $cTopbar    = $sanitizeHex($_POST['custom_topbar'] ?? '', '#191919');
        $cText      = $sanitizeHex($_POST['custom_text'] ?? '', '#191919');

        $st = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $st->execute(['grid_cols', (string)$cols]);
        $st->execute(['container_width', $cw]);
        $st->execute(['color_theme', $themeKey]);
        $searchShapeSave = in_array($_POST['search_bar_shape'] ?? 'rect', ['rect', 'pill'], true) ? $_POST['search_bar_shape'] : 'rect';
        $st->execute(['site_name', $siteName]);
        $st->execute(['search_bar_shape', $searchShapeSave]);
        $st->execute(['custom_primary', $cPrimary]);
        $st->execute(['custom_secondary', $cSecondary]);
        $st->execute(['custom_accent', $cAccent]);
        $st->execute(['custom_bg', $cBg]);
        $st->execute(['custom_surface', $cSurface]);
        $st->execute(['custom_topbar', $cTopbar]);
        $st->execute(['custom_text', $cText]);

        $settings['color_theme'] = $themeKey;
        $settings['custom_primary'] = $cPrimary;
        $settings['custom_secondary'] = $cSecondary;
        $settings['custom_accent'] = $cAccent;
        $settings['custom_bg'] = $cBg;
        $settings['custom_surface'] = $cSurface;
        $settings['custom_topbar'] = $cTopbar;
        $settings['custom_text'] = $cText;
        $themes = getColorThemes($settings);

        $notice = 'Настройки дизайна, цветовой темы и ручной палитры обновлены!';
    }

    // 2. Сохранение настроек оплаты (Онлайн, TBC Bank, Bank of Georgia, Прямой перевод IBAN, Оплата при получении)
    if (isset($_POST['save_payments'])) {
        $payFields = [
            'pay_online_enabled' => isset($_POST['pay_online_enabled']) ? '1' : '0',
            'pay_online_merchant' => trim($_POST['pay_online_merchant'] ?? ''),
            'pay_tbc_enabled' => isset($_POST['pay_tbc_enabled']) ? '1' : '0',
            'pay_tbc_client_id' => trim($_POST['pay_tbc_client_id'] ?? ''),
            'pay_tbc_iban' => trim($_POST['pay_tbc_iban'] ?? ''),
            'pay_bog_enabled' => isset($_POST['pay_bog_enabled']) ? '1' : '0',
            'pay_bog_client_id' => trim($_POST['pay_bog_client_id'] ?? ''),
            'pay_bog_iban' => trim($_POST['pay_bog_iban'] ?? ''),
            'pay_transfer_enabled' => isset($_POST['pay_transfer_enabled']) ? '1' : '0',
            'pay_transfer_details' => trim($_POST['pay_transfer_details'] ?? ''),
            'pay_cod_enabled' => isset($_POST['pay_cod_enabled']) ? '1' : '0',
            'pay_cod_note' => trim($_POST['pay_cod_note'] ?? ''),
        ];
        $stmt = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        foreach ($payFields as $k => $v) {
            $stmt->execute([$k, $v]);
        }
        $notice = 'Настройки приёма платежей (TBC Bank, Bank of Georgia, Онлайн, IBAN, Наложенный платёж) обновлены!';
    }

    // 3. Создание новой страницы сайта (с автолокализацией заголовка на 4 языка)
    if (isset($_POST['create_page'])) {
        $titleInput = trim($_POST['page_title'] ?? '');
        $slugInput = preg_replace('/[^a-z0-9\-]/', '-', strtolower(trim($_POST['page_slug'] ?? '')));
        $slugInput = trim($slugInput, '-');
        if ($titleInput !== '' && $slugInput !== '') {
            $tr = buildMultilangValues($titleInput, $pdo);
            $stmt = $pdo->prepare("INSERT INTO pages (slug, is_system, show_in_menu, title_ru, title_en, title_ka, title_uk, sort_order) VALUES (?, 0, 1, ?, ?, ?, ?, 10)");
            $stmt->execute([$slugInput, $tr['ru'], $tr['en'], $tr['ka'], $tr['uk']]);
            $newPageId = (int)$pdo->lastInsertId();
            // Добавляем стартовый текстовый блок на новую страницу
            $pdo->prepare("INSERT INTO page_blocks (page_id, block_type, title_ru, title_en, title_ka, title_uk, content_ru, content_en, content_ka, content_uk, sort_order) VALUES (?, 'rich_text', ?, ?, ?, ?, ?, ?, ?, ?, 1)")
                ->execute([$newPageId, $tr['ru'], $tr['en'], $tr['ka'], $tr['uk'], $tr['ru'], $tr['en'], $tr['ka'], $tr['uk']]);
            $notice = 'Новая страница создана и автоматически локализована на 4 языка!';
            header("Location: admin.php?tab=builder&page_id=$newPageId");
            exit;
        }
    }

    // 4. Редактирование метаданных страницы
    if (isset($_POST['update_page'])) {
        $pid = (int)($_POST['page_id'] ?? 0);
        $showMenu = isset($_POST['show_in_menu']) ? 1 : 0;
        $stmt = $pdo->prepare("UPDATE pages SET title_ru=?, title_en=?, title_ka=?, title_uk=?, show_in_menu=?, sort_order=? WHERE id=?");
        $stmt->execute([
            trim($_POST['title_ru'] ?? ''),
            trim($_POST['title_en'] ?? ''),
            trim($_POST['title_ka'] ?? ''),
            trim($_POST['title_uk'] ?? ''),
            $showMenu,
            (int)($_POST['sort_order'] ?? 0),
            $pid
        ]);
        $notice = 'Параметры и переводы страницы сохранены!';
    }

    // 5. Удаление пользовательской страницы
    if (isset($_POST['delete_page'])) {
        $pid = (int)($_POST['page_id'] ?? 0);
        $pdo->prepare("DELETE FROM page_blocks WHERE page_id = ?")->execute([$pid]);
        $pdo->prepare("DELETE FROM pages WHERE id = ? AND is_system = 0")->execute([$pid]);
        $notice = 'Страница удалена.';
    }

    // 6. Добавление нового блока в конструктор страниц (включая слайдер категорий с изображениями)
    if (isset($_POST['add_block'])) {
        $pid = (int)($_POST['page_id'] ?? 1);
        $bType = $_POST['block_type'] ?? 'rich_text';
        $bTitle = trim($_POST['block_title'] ?? '');
        $bContent = trim($_POST['block_content'] ?? '');
        $bColW = max(0, min(12, (int)($_POST['col_width'] ?? 12)));
        $bSidePos = (($_POST['side_pos'] ?? 'left') === 'right') ? 'right' : 'left';
        $sort = (int)($_POST['sort_order'] ?? 10);

        $tMap = $bTitle !== '' ? buildMultilangValues($bTitle, $pdo) : ['ru'=>'','en'=>'','ka'=>'','uk'=>''];
        $cMap = $bContent !== '' ? buildMultilangValues($bContent, $pdo) : ['ru'=>'','en'=>'','ka'=>'','uk'=>''];

        $stmt = $pdo->prepare("
            INSERT INTO page_blocks (page_id, block_type, col_width, side_pos, title_ru, title_en, title_ka, title_uk, content_ru, content_en, content_ka, content_uk, config_json, sort_order)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
        ");
        $stmt->execute([$pid, $bType, $bColW, $bSidePos, $tMap['ru'], $tMap['en'], $tMap['ka'], $tMap['uk'], $cMap['ru'], $cMap['en'], $cMap['ka'], $cMap['uk'], $sort]);
        $notice = 'Новый блок добавлен на страницу и переведён на все 4 языка!';
    }

    // 7. Обновление существующего блока конструктора (включая ширину 0..12 колонок и позицию боковой колонки left/right)
    if (isset($_POST['update_block'])) {
        $bid = (int)($_POST['block_id'] ?? 0);
        $active = isset($_POST['is_active']) ? 1 : 0;
        $pColW = max(0, min(12, (int)($_POST['col_width'] ?? 12)));
        $pSidePos = (($_POST['side_pos'] ?? 'left') === 'right') ? 'right' : 'left';
        $stmt = $pdo->prepare("
            UPDATE page_blocks SET
                col_width=?, side_pos=?,
                title_ru=?, title_en=?, title_ka=?, title_uk=?,
                content_ru=?, content_en=?, content_ka=?, content_uk=?,
                sort_order=?, is_active=?
            WHERE id=?
        ");
        $stmt->execute([
            $pColW, $pSidePos,
            trim($_POST['title_ru'] ?? ''), trim($_POST['title_en'] ?? ''), trim($_POST['title_ka'] ?? ''), trim($_POST['title_uk'] ?? ''),
            trim($_POST['content_ru'] ?? ''), trim($_POST['content_en'] ?? ''), trim($_POST['content_ka'] ?? ''), trim($_POST['content_uk'] ?? ''),
            (int)($_POST['sort_order'] ?? 0), $active, $bid
        ]);
        $notice = 'Блок конструктора обновлён и синхронизирован с макетом страницы!';
    }

    // 8. Удаление блока конструктора
    if (isset($_POST['delete_block'])) {
        $bid = (int)($_POST['block_id'] ?? 0);
        $pdo->prepare("DELETE FROM page_blocks WHERE id = ?")->execute([$bid]);
        $notice = 'Блок удалён со страницы.';
    }

    // 9. Загрузка новых файлов на сервер в /uploads/
    if (isset($_POST['upload_media']) && !empty($_FILES['media_file']['name'])) {
        $uploadDir = __DIR__ . '/uploads';
        if (!is_dir($uploadDir)) {
            @mkdir($uploadDir, 0775, true);
        }
        $origName = basename($_FILES['media_file']['name']);
        $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
        $allowed = ['jpg', 'jpeg', 'png', 'webp', 'gif', 'svg', 'pdf', 'zip'];
        if (in_array($ext, $allowed, true) && $_FILES['media_file']['error'] === UPLOAD_ERR_OK) {
            $safeName = date('Ymd_His_') . bin2hex(random_bytes(4)) . '.' . $ext;
            $targetPath = $uploadDir . '/' . $safeName;
            if (move_uploaded_file($_FILES['media_file']['tmp_name'], $targetPath)) {
                $relPath = 'uploads/' . $safeName;
                $size = (int)$_FILES['media_file']['size'];
                $pdo->prepare("INSERT INTO media_files (file_name, file_path, file_type, file_size) VALUES (?, ?, ?, ?)")
                    ->execute([$origName, $relPath, $ext, $size]);
                $notice = "Файл «{$origName}» успешно загружен в {$relPath}!";
            }
        } else {
            $notice = 'Ошибка загрузки: допустимы jpg, png, webp, gif, svg, pdf, zip.';
        }
    }

    // 10. Обновление изображения и названий категории (для слайдера категорий)
    if (isset($_POST['update_category'])) {
        $cid = (int)($_POST['category_id'] ?? 0);
        $imgUrl = trim($_POST['image_url'] ?? '');
        $pdo->prepare("UPDATE categories SET image_url=?, title_ru=?, title_en=?, title_ka=?, title_uk=? WHERE id=?")
            ->execute([
                $imgUrl,
                trim($_POST['title_ru'] ?? ''),
                trim($_POST['title_en'] ?? ''),
                trim($_POST['title_ka'] ?? ''),
                trim($_POST['title_uk'] ?? ''),
                $cid
            ]);
        $notice = 'Категория и её изображение для слайдера обновлены!';
    }

    // 11. Добавление товара с указанием остатка на складе
    // 10.9 Сохранение настроек региональных валют и курсов конвертации относительно 1 грузинского лари (GEL)
    if (isset($_POST['save_regional_currencies'])) {
        $defCurr = strtoupper(trim((string)($_POST['default_currency'] ?? 'GEL')));
        $currList = alicmsGetCurrencies($settings);
        $updatedRates = [];
        foreach ($currList as $cCode => $cMeta) {
            $inRate = isset($_POST['curr_rate'][$cCode]) ? (float)str_replace(',', '.', (string)$_POST['curr_rate'][$cCode]) : (float)$cMeta['rate'];
            if ($cCode === 'GEL') $inRate = 1.0;
            if ($inRate <= 0) $inRate = (float)$cMeta['rate'];
            $inRegion = trim((string)($_POST['curr_region'][$cCode] ?? $cMeta['region']));
            $updatedRates[$cCode] = [
                'code'   => $cCode,
                'symbol' => $cMeta['symbol'],
                'name'   => $cMeta['name'],
                'region' => $inRegion !== '' ? $inRegion : $cMeta['region'],
                'rate'   => round($inRate, 4),
                'pos'    => $cMeta['pos'],
            ];
        }
        if (!isset($updatedRates[$defCurr])) {
            $defCurr = 'GEL';
        }
        $stSet = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $stSet->execute(['default_currency', $defCurr]);
        $stSet->execute(['currency_rates_json', json_encode($updatedRates, JSON_UNESCAPED_UNICODE)]);
        $settings['default_currency'] = $defCurr;
        $settings['currency_rates_json'] = json_encode($updatedRates, JSON_UNESCAPED_UNICODE);
        $notice = 'Региональные валюты и курсы относительно грузинского лари (GEL ₾) сохранены!';
    }

    if (isset($_POST['add_product'])) {
        $catId = (int)($_POST['category_id'] ?? 1);
        $title = trim($_POST['title'] ?? '');
        $price = (float)($_POST['price'] ?? 0);
        $oldPrice = $_POST['old_price'] !== '' ? (float)$_POST['old_price'] : null;
        $stockQty = max(0, (int)($_POST['stock_qty'] ?? 25));
        $img = trim($_POST['image_url'] ?? '') ?: 'https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=500';
        if ($title !== '' && $price > 0) {
            $tRu = t($title, 'ru', $pdo);
            $tEn = t($title, 'en', $pdo);
            $tKa = t($title, 'ka', $pdo);
            $tUk = t($title, 'uk', $pdo);
            $stmt = $pdo->prepare("INSERT INTO products (category_id, title, title_ru, title_en, title_ka, title_uk, price, old_price, stock_qty, sold_count, image_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)");
            $stmt->execute([$catId, $title, $tRu, $tEn, $tKa, $tUk, $price, $oldPrice, $stockQty, $img]);
            $notice = 'Товар добавлен на склад и переведён на все языки!';
        }
    }

    // 11.1 Обновление остатка, цены и проданных единиц товара
    if (isset($_POST['update_product_stock'])) {
        $pid = (int)($_POST['product_id'] ?? 0);
        $newPrice = max(0.01, (float)($_POST['price'] ?? 0));
        $newStock = max(0, (int)($_POST['stock_qty'] ?? 0));
        $newSold  = max(0, (int)($_POST['sold_count'] ?? 0));
        $pdo->prepare("UPDATE products SET price = ?, stock_qty = ?, sold_count = ? WHERE id = ?")
            ->execute([$newPrice, $newStock, $newSold, $pid]);
        $notice = 'Остаток, цена и счётчик продаж товара обновлены!';
    }

    // 12. Управление оплатой и статусом заказа (с автоматическим пересчётом оплаты и возвратом остатка при отмене/возврате)
    if (isset($_POST['update_order_finance'])) {
        $oid = (int)($_POST['order_id'] ?? 0);
        $newPayStatus = in_array($_POST['payment_status'] ?? '', ['pending', 'paid', 'refunded'], true) ? $_POST['payment_status'] : 'pending';
        $newStatus = in_array($_POST['status'] ?? '', ['new', 'paid', 'shipping', 'completed'], true) ? $_POST['status'] : 'new';

        $ordRowStmt = $pdo->prepare("SELECT * FROM orders WHERE id = ? LIMIT 1");
        $ordRowStmt->execute([$oid]);
        $ordRow = $ordRowStmt->fetch(PDO::FETCH_ASSOC);

        if ($ordRow) {
            $paidAmt = ($newPayStatus === 'paid') ? (float)$ordRow['total_amount'] : 0.00;
            $stockDeducted = (int)$ordRow['stock_deducted'];

            if ($newPayStatus === 'refunded' && $stockDeducted === 1) {
                $items = json_decode($ordRow['items_json'] ?: '[]', true) ?: [];
                $retStmt = $pdo->prepare("UPDATE products SET stock_qty = stock_qty + ?, sold_count = GREATEST(0, sold_count - ?) WHERE id = ?");
                foreach ($items as $it) {
                    $retStmt->execute([(int)$it['qty'], (int)$it['qty'], (int)$it['id']]);
                }
                $stockDeducted = 0;
            } elseif ($newPayStatus !== 'refunded' && $stockDeducted === 0) {
                $items = json_decode($ordRow['items_json'] ?: '[]', true) ?: [];
                $dedStmt = $pdo->prepare("UPDATE products SET stock_qty = GREATEST(0, stock_qty - ?), sold_count = sold_count + ? WHERE id = ?");
                foreach ($items as $it) {
                    $dedStmt->execute([(int)$it['qty'], (int)$it['qty'], (int)$it['id']]);
                }
                $stockDeducted = 1;
            }

            $pdo->prepare("UPDATE orders SET payment_status = ?, paid_amount = ?, status = ?, stock_deducted = ? WHERE id = ?")
                ->execute([$newPayStatus, $paidAmt, $newStatus, $stockDeducted, $oid]);
            $notice = "Финансовый и складской статус заказа #{$oid} обновлён!";
        }
    }

    // 13. Раздел БЕЗОПАСНОСТЬ: настройки ядра, блокировка/разблокировка IP, блокировка VPN, очистка логов
    if (isset($_POST['save_security_settings'])) {
        $st = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $st->execute(['sec_enabled', isset($_POST['sec_enabled']) ? '1' : '0']);
        $st->execute(['sec_block_vpn', isset($_POST['sec_block_vpn']) ? '1' : '0']);
        $st->execute(['sec_waf_enabled', isset($_POST['sec_waf_enabled']) ? '1' : '0']);
        $st->execute(['sec_ddos_rpm', (string)max(20, min(1000, (int)($_POST['sec_ddos_rpm'] ?? 90)))]);
        $st->execute(['sec_auto_ban_score', (string)max(0, min(100, (int)($_POST['sec_auto_ban_score'] ?? 80)))]);
        foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $row) {
            $settings[$row['setting_key']] = $row['setting_val'];
        }
        $notice = 'Параметры защиты ядра CMS, Anti-DDoS и VPN-фильтра сохранены!';
    }

    if (isset($_POST['save_mail_settings'])) {
        $st = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $driver = ($_POST['mail_driver'] ?? 'mail') === 'smtp' ? 'smtp' : 'mail';
        $st->execute(['mail_driver', $driver]);
        $st->execute(['mail_from_email', trim($_POST['mail_from_email'] ?? '')]);
        $st->execute(['mail_from_name', trim($_POST['mail_from_name'] ?? 'AliCMS') ?: 'AliCMS']);
        $st->execute(['smtp_host', trim($_POST['smtp_host'] ?? '')]);
        $st->execute(['smtp_port', (string)max(1, min(65535, (int)($_POST['smtp_port'] ?? 587)))]);
        $enc = in_array($_POST['smtp_encryption'] ?? 'tls', ['none', 'tls', 'ssl'], true) ? $_POST['smtp_encryption'] : 'tls';
        $st->execute(['smtp_encryption', $enc]);
        $st->execute(['smtp_user', trim($_POST['smtp_user'] ?? '')]);
        if (($_POST['smtp_pass'] ?? '') !== '') {
            $st->execute(['smtp_pass', (string)$_POST['smtp_pass']]);
        }
        foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $row) {
            $settings[$row['setting_key']] = $row['setting_val'];
        }
        $notice = 'Настройки отправки почты (PHP mail / SMTP) сохранены!';
    }

    if (isset($_POST['send_test_email'])) {
        $testTo = trim($_POST['test_email_to'] ?? ($_SESSION['admin_user']['email'] ?? ''));
        $resMail = alicmsSendEmail(
            $settings,
            $testTo,
            ($settings['site_name'] ?? 'AliCMS') . ' — Тестовое письмо (v5.8.3)',
            '<p>Почтовый модуль <b>AliCMS v5.8.3</b> работает корректно. Отправка писем восстановления пароля активна.</p>'
        );
        if ($resMail['ok']) {
            $notice = "Тестовое письмо успешно отправлено на {$testTo}!";
        } else {
            $errorNotice = 'Ошибка отправки тестового письма: ' . $resMail['error'];
        }
    }

    if (isset($_POST['regenerate_master_key'])) {
        $pdo->prepare("DELETE FROM settings WHERE setting_key IN ('admin_master_key_hash', 'admin_master_key_hint')")->execute();
        unset($settings['admin_master_key_hash'], $settings['admin_master_key_hint']);
        $newPlainMaster = alicmsEnsureMasterRecoveryKey($pdo, $settings);
        $_SESSION['flash_new_master_key'] = $newPlainMaster;
        $notice = 'Сгенерирован новый резервный мастер-ключ администратора! Обязательно сохраните его прямо сейчас.';
    }

    if (isset($_POST['block_ip_action'])) {
        $targetIp = trim($_POST['ip_address'] ?? '');
        $banReason = trim($_POST['ban_reason'] ?? 'Индивидуальная блокировка администратором') ?: 'Индивидуальная блокировка администратором';
        if (filter_var($targetIp, FILTER_VALIDATE_IP)) {
            $pdo->prepare("REPLACE INTO blocked_ips (ip_address, reason, blocked_by, expires_at) VALUES (?, ?, ?, NULL)")
                ->execute([$targetIp, $banReason, (is_array($_SESSION['admin_user'] ?? null) ? ($_SESSION['admin_user']['email'] ?? 'admin') : 'admin')]);
            $notice = "IP-адрес {$targetIp} индивидуально заблокирован!";
        } else {
            $notice = 'Указан некорректный IPv4 / IPv6 адрес.';
        }
    }

    if (isset($_POST['unblock_ip_action'])) {
        $targetIp = trim($_POST['ip_address'] ?? '');
        $pdo->prepare("DELETE FROM blocked_ips WHERE ip_address = ?")->execute([$targetIp]);
        $notice = "IP-адрес {$targetIp} разблокирован.";
    }

    if (isset($_POST['clear_security_logs'])) {
        $pdo->exec("TRUNCATE TABLE security_logs");
        $notice = 'Журнал входящих соединений очищен.';
    }

    if (isset($_POST['delete_product'])) {
        $delId = (int)($_POST['product_id'] ?? 0);
        $pdo->prepare("DELETE FROM products WHERE id = ?")->execute([$delId]);
        $notice = 'Товар удалён.';
    }

    // 8.1 Создание полного бэкапа сайта и базы данных на сервере
    if (isset($_POST['create_full_backup'])) {
        $bRes = alicmsCreateFullBackup($pdo, 'manual', __DIR__);
        if (!empty($bRes['ok'])) {
            $maxKeep = max(1, min(100, (int)($settings['backup_max_keep'] ?? 10)));
            alicmsEnforceBackupRetention($maxKeep, __DIR__);
            $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)")
                ->execute(['backup_last_status', 'OK (ручной): ' . $bRes['filename'] . ' (' . $bRes['created_at'] . ')']);
            $notice = 'Полный бэкап сайта и БД успешно создан: ' . $bRes['filename'] . ' (' . alicmsFormatBytes((int)$bRes['size_bytes']) . ', файлов: ' . (int)$bRes['files_count'] . ').';
        } else {
            $errorNotice = $bRes['error'] ?? 'Не удалось создать резервную копию.';
        }
        $tab = 'backups';
    }

    // 8.2 Восстановление сайта и/или базы данных из файла резервной копии на сервере
    if (isset($_POST['restore_from_backup'])) {
        $targetBackup = basename((string)($_POST['backup_filename'] ?? ''));
        $restoreScope = (string)($_POST['restore_scope'] ?? 'full'); // full | db_only | files_only
        $doFiles = ($restoreScope === 'full' || $restoreScope === 'files_only');
        $doDb    = ($restoreScope === 'full' || $restoreScope === 'db_only');

        $rRes = alicmsRestoreFromBackup($pdo, $targetBackup, $doFiles, $doDb, __DIR__);
        if (!empty($rRes['ok'])) {
            $parts = [];
            if ($doFiles) $parts[] = 'восстановлено файлов: ' . (int)$rRes['restored_files'];
            if ($doDb)    $parts[] = 'база данных полностью импортирована';
            $notice = 'Восстановление из архива «' . $targetBackup . '» успешно выполнено (' . implode(', ', $parts) . ').';
        } else {
            $errorNotice = $rRes['error'] ?? 'Ошибка при восстановлении из резервной копии.';
        }
        $tab = 'backups';
    }

    // 8.3 Загрузка готового ZIP-архива бэкапа на сервер для последующего восстановления
    if (isset($_POST['upload_backup_file']) && !empty($_FILES['backup_zip']['name'])) {
        $origName = basename((string)$_FILES['backup_zip']['name']);
        $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
        if ($ext !== 'zip') {
            $errorNotice = 'Разрешена загрузка только ZIP-архивов резервных копий (.zip).';
        } elseif (($_FILES['backup_zip']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            $errorNotice = 'Ошибка загрузки файла архива на сервер (код: ' . (int)$_FILES['backup_zip']['error'] . ').';
        } else {
            $safeBase = preg_replace('/[^a-zA-Z0-9._-]/', '_', pathinfo($origName, PATHINFO_FILENAME));
            if ($safeBase === '') $safeBase = 'uploaded-backup-' . date('Y-m-d_H-i-s');
            $destName = $safeBase . '.zip';
            $destPath = alicmsGetBackupDir(__DIR__) . DIRECTORY_SEPARATOR . $destName;
            if (file_exists($destPath)) {
                $destName = $safeBase . '-' . date('His') . '.zip';
                $destPath = alicmsGetBackupDir(__DIR__) . DIRECTORY_SEPARATOR . $destName;
            }
            if (@move_uploaded_file($_FILES['backup_zip']['tmp_name'], $destPath)) {
                $notice = 'Архив резервной копии загружен на сервер: ' . $destName . '. Теперь вы можете выполнить из него восстановление.';
            } else {
                $errorNotice = 'Не удалось сохранить загруженный архив в директорию backups/.';
            }
        }
        $tab = 'backups';
    }

    // 8.4 Удаление файла резервной копии с сервера
    if (isset($_POST['delete_backup_file'])) {
        $delBackup = basename((string)($_POST['backup_filename'] ?? ''));
        if ($delBackup !== '' && strtolower(pathinfo($delBackup, PATHINFO_EXTENSION)) === 'zip') {
            $delPath = alicmsGetBackupDir(__DIR__) . DIRECTORY_SEPARATOR . $delBackup;
            if (is_file($delPath) && @unlink($delPath)) {
                $notice = 'Файл резервной копии «' . $delBackup . '» удалён с сервера.';
            } else {
                $errorNotice = 'Не удалось удалить файл резервной копии.';
            }
        }
        $tab = 'backups';
    }

    // 8.5 Сохранение расписания автоматического резервного копирования
    if (isset($_POST['save_backup_schedule'])) {
        $autoEn = isset($_POST['backup_auto_enabled']) ? '1' : '0';
        $intHours = max(1, min(720, (int)($_POST['backup_interval_hours'] ?? 24)));
        $maxKeep = max(1, min(100, (int)($_POST['backup_max_keep'] ?? 10)));

        $stB = $pdo->prepare("REPLACE INTO settings (setting_key, setting_val) VALUES (?, ?)");
        $stB->execute(['backup_auto_enabled', $autoEn]);
        $stB->execute(['backup_interval_hours', (string)$intHours]);
        $stB->execute(['backup_max_keep', (string)$maxKeep]);

        alicmsEnforceBackupRetention($maxKeep, __DIR__);
        $notice = 'Настройки автоматического резервного копирования по расписанию сохранены.';
        $tab = 'backups';
    }

    // =========================================================================
    // 9. ФАЙЛОВЫЙ МЕНЕДЖЕР: ОПЕРАЦИИ С ФАЙЛАМИ И ДИРЕКТОРИЯМИ НА СЕРВЕРЕ
    // =========================================================================
    $fmProtectedCore = ['config.php'];

    // 9.1 Создание новой папки
    if (isset($_POST['fm_create_folder'])) {
        $curDirRel = (string)($_POST['fm_dir'] ?? '');
        $curDirAbs = alicmsFmResolvePath($curDirRel, __DIR__);
        $folderName = trim((string)($_POST['folder_name'] ?? ''));
        $folderName = preg_replace('/[\\\/\0:*?"<>|]/', '', $folderName);

        if ($curDirAbs === null || !is_dir($curDirAbs)) {
            $errorNotice = 'Целевая директория не найдена.';
        } elseif ($folderName === '' || $folderName === '.' || $folderName === '..') {
            $errorNotice = 'Укажите корректное имя новой папки.';
        } else {
            $newFolderAbs = $curDirAbs . DIRECTORY_SEPARATOR . $folderName;
            if (file_exists($newFolderAbs)) {
                $errorNotice = 'Папка или файл с таким именем уже существует.';
            } elseif (@mkdir($newFolderAbs, 0755, true)) {
                $notice = 'Папка «' . $folderName . '» успешно создана.';
            } else {
                $errorNotice = 'Не удалось создать папку (проверьте права доступа).';
            }
        }
        $tab = 'files';
    }

    // 9.2 Создание нового файла
    if (isset($_POST['fm_create_file'])) {
        $curDirRel = (string)($_POST['fm_dir'] ?? '');
        $curDirAbs = alicmsFmResolvePath($curDirRel, __DIR__);
        $fileName = trim((string)($_POST['file_name'] ?? ''));
        $fileName = preg_replace('/[\\\/\0:*?"<>|]/', '', $fileName);
        $initialContent = (string)($_POST['file_content'] ?? '');

        if ($curDirAbs === null || !is_dir($curDirAbs)) {
            $errorNotice = 'Целевая директория не найдена.';
        } elseif ($fileName === '' || $fileName === '.' || $fileName === '..') {
            $errorNotice = 'Укажите корректное имя нового файла.';
        } elseif (alicmsFmIsBlockedUpload($curDirRel, $fileName)) {
            $errorNotice = 'Создание исполняемых скриптов и SVG в директории uploads/ запрещено политикой безопасности.';
        } else {
            $newFileAbs = $curDirAbs . DIRECTORY_SEPARATOR . $fileName;
            if (file_exists($newFileAbs)) {
                $errorNotice = 'Файл с таким именем уже существует.';
            } elseif (@file_put_contents($newFileAbs, $initialContent) !== false) {
                $notice = 'Файл «' . $fileName . '» успешно создан.';
            } else {
                $errorNotice = 'Не удалось создать файл на сервере.';
            }
        }
        $tab = 'files';
    }

    // 9.3 Загрузка одного или нескольких файлов в текущую папку
    if (isset($_POST['fm_upload_files']) && !empty($_FILES['fm_uploads']['name'])) {
        $curDirRel = (string)($_POST['fm_dir'] ?? '');
        $curDirAbs = alicmsFmResolvePath($curDirRel, __DIR__);
        if ($curDirAbs === null || !is_dir($curDirAbs)) {
            $errorNotice = 'Целевая директория для загрузки не найдена.';
        } else {
            $names = (array)$_FILES['fm_uploads']['name'];
            $tmps  = (array)$_FILES['fm_uploads']['tmp_name'];
            $errs  = (array)$_FILES['fm_uploads']['error'];
            $uploadedOk = 0;
            foreach ($names as $k => $rawN) {
                if (($errs[$k] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) continue;
                $cleanN = preg_replace('/[\\\/\0:*?"<>|]/', '_', basename((string)$rawN));
                if ($cleanN === '' || $cleanN === '.' || $cleanN === '..') continue;
                if (alicmsFmIsBlockedUpload($curDirRel, $cleanN)) {
                    $errorNotice = 'Загрузка исполняемых скриптов и SVG в директорию uploads/ запрещена политикой безопасности.';
                    continue;
                }
                $dest = $curDirAbs . DIRECTORY_SEPARATOR . $cleanN;
                if (@move_uploaded_file($tmps[$k], $dest)) {
                    $uploadedOk++;
                }
            }
            if ($uploadedOk > 0) {
                $notice = 'Успешно загружено файлов: ' . $uploadedOk . '.';
            } else {
                $errorNotice = 'Не удалось загрузить выбранные файлы.';
            }
        }
        $tab = 'files';
    }

    // 9.4 Сохранение отредактированного текстового/кодового файла
    if (isset($_POST['fm_save_file_content'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);
        $newContent = (string)($_POST['fm_editor_content'] ?? '');

        if ($targetAbs === null || !is_file($targetAbs)) {
            $errorNotice = 'Редактируемый файл не найден.';
        } else {
            // Автоматическая резервная копия .bak перед изменением критических PHP/config файлов
            $ext = strtolower(pathinfo($targetAbs, PATHINFO_EXTENSION));
            if (in_array($ext, ['php', 'htaccess', 'json'], true)) {
                @copy($targetAbs, $targetAbs . '.bak');
            }
            if (@file_put_contents($targetAbs, $newContent) !== false) {
                $notice = 'Файл «' . basename($targetAbs) . '» успешно сохранён.';
            } else {
                $errorNotice = 'Ошибка записи в файл (проверьте права доступа на сервере).';
            }
        }
        $tab = 'files';
    }

    // 9.5 Переименование или перемещение файла/папки
    if (isset($_POST['fm_rename_item'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);
        $newName = trim((string)($_POST['new_name'] ?? ''));
        $newName = preg_replace('/[\\\/\0:*?"<>|]/', '', $newName);
        $rootReal = realpath(__DIR__);

        if ($targetAbs === null || !file_exists($targetAbs) || $targetAbs === $rootReal) {
            $errorNotice = 'Объект для переименования не найден.';
        } elseif (in_array(alicmsFmNormalizeRel($targetAbs, __DIR__), $fmProtectedCore, true)) {
            $errorNotice = 'Системный файл config.php защищён от переименования.';
        } elseif ($newName === '' || $newName === '.' || $newName === '..') {
            $errorNotice = 'Укажите корректное новое имя.';
        } else {
            $destAbs = dirname($targetAbs) . DIRECTORY_SEPARATOR . $newName;
            if (file_exists($destAbs)) {
                $errorNotice = 'Файл или папка с именем «' . $newName . '» уже существует.';
            } elseif (@rename($targetAbs, $destAbs)) {
                $notice = 'Успешно переименовано в «' . $newName . '».';
            } else {
                $errorNotice = 'Не удалось переименовать объект.';
            }
        }
        $tab = 'files';
    }

    // 9.6 Копирование файла или папки
    if (isset($_POST['fm_copy_item'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);
        $copyName = trim((string)($_POST['copy_name'] ?? ''));
        $copyName = preg_replace('/[\\\/\0:*?"<>|]/', '', $copyName);
        $rootReal = realpath(__DIR__);

        if ($targetAbs === null || !file_exists($targetAbs) || $targetAbs === $rootReal) {
            $errorNotice = 'Исходный объект для копирования не найден.';
        } elseif ($copyName === '' || $copyName === '.' || $copyName === '..') {
            $errorNotice = 'Укажите имя копии.';
        } else {
            $destAbs = dirname($targetAbs) . DIRECTORY_SEPARATOR . $copyName;
            if (file_exists($destAbs)) {
                $errorNotice = 'Объект с именем «' . $copyName . '» уже существует.';
            } elseif (alicmsFmCopyRecursive($targetAbs, $destAbs)) {
                $notice = 'Создана копия «' . $copyName . '».';
            } else {
                $errorNotice = 'Не удалось скопировать объект.';
            }
        }
        $tab = 'files';
    }

    // 9.7 Изменение прав доступа CHMOD
    if (isset($_POST['fm_chmod_item'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);
        $modeStr = trim((string)($_POST['chmod_mode'] ?? ''));
        $rootReal = realpath(__DIR__);

        if ($targetAbs === null || !file_exists($targetAbs) || $targetAbs === $rootReal) {
            $errorNotice = 'Объект не найден.';
        } elseif (!preg_match('/^0?[0-7]{3}$/', $modeStr)) {
            $errorNotice = 'Укажите корректный восьмеричный код прав (например, 0644 или 0755).';
        } else {
            $octVal = octdec(ltrim($modeStr, '0') ?: '0');
            if (@chmod($targetAbs, $octVal)) {
                $notice = 'Права доступа (CHMOD ' . sprintf('%04o', $octVal) . ') для «' . basename($targetAbs) . '» обновлены.';
            } else {
                $errorNotice = 'Не удалось изменить права доступа (возможно, ограничение ОС/хостинга).';
            }
        }
        $tab = 'files';
    }

    // 9.8 Упаковка файла/папки в ZIP-архив
    if (isset($_POST['fm_zip_item'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);
        $rootReal = realpath(__DIR__);

        if (!class_exists('ZipArchive')) {
            $errorNotice = 'Расширение ZipArchive не установлено на сервере.';
        } elseif ($targetAbs === null || !file_exists($targetAbs) || $targetAbs === $rootReal) {
            $errorNotice = 'Объект для архивации не найден.';
        } else {
            $baseName = basename($targetAbs);
            $zipName = $baseName . '-' . date('Ymd_His') . '.zip';
            $zipDest = dirname($targetAbs) . DIRECTORY_SEPARATOR . $zipName;
            $za = new ZipArchive();
            if ($za->open($zipDest, ZipArchive::CREATE | ZipArchive::OVERWRITE) === true) {
                if (is_dir($targetAbs)) {
                    $za->addEmptyDir($baseName);
                    alicmsFmAddDirToZip($za, $targetAbs, $baseName);
                } else {
                    $za->addFile($targetAbs, $baseName);
                }
                $za->close();
                $notice = 'Создан ZIP-архив: «' . $zipName . '».';
            } else {
                $errorNotice = 'Не удалось создать ZIP-архив.';
            }
        }
        $tab = 'files';
    }

    // 9.9 Распаковка ZIP-архива в текущую директорию
    if (isset($_POST['fm_unzip_item'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);

        if (!class_exists('ZipArchive')) {
            $errorNotice = 'Расширение ZipArchive не установлено на сервере.';
        } elseif ($targetAbs === null || !is_file($targetAbs) || strtolower(pathinfo($targetAbs, PATHINFO_EXTENSION)) !== 'zip') {
            $errorNotice = 'Указанный ZIP-архив не найден.';
        } else {
            $extractDir = dirname($targetAbs);
            $za = new ZipArchive();
            if ($za->open($targetAbs) === true) {
                $extracted = 0;
                for ($i = 0; $i < $za->numFiles; $i++) {
                    $en = $za->getNameIndex($i);
                    if (!is_string($en) || strpos($en, '..') !== false) continue;
                    $cleanEn = ltrim(str_replace('\\', '/', $en), '/');
                    if ($cleanEn === '') continue;
                    $relExtractDir = alicmsFmNormalizeRel($extractDir, __DIR__);
                    if (alicmsFmIsBlockedUpload($relExtractDir, basename($cleanEn))) continue;
                    $outPath = $extractDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $cleanEn);
                    if (substr($cleanEn, -1) === '/') {
                        if (!is_dir($outPath)) @mkdir($outPath, 0755, true);
                    } else {
                        $pDir = dirname($outPath);
                        if (!is_dir($pDir)) @mkdir($pDir, 0755, true);
                        $buf = $za->getFromIndex($i);
                        if ($buf !== false) {
                            @file_put_contents($outPath, $buf);
                            $extracted++;
                        }
                    }
                }
                $za->close();
                $notice = 'Архив «' . basename($targetAbs) . '» распакован (извлечено файлов: ' . $extracted . ').';
            } else {
                $errorNotice = 'Не удалось открыть ZIP-архив для распаковки.';
            }
        }
        $tab = 'files';
    }

    // 9.10 Удаление файла или папки (одиночное или массовое)
    if (isset($_POST['fm_delete_item'])) {
        $targetRel = (string)($_POST['fm_target'] ?? '');
        $targetAbs = alicmsFmResolvePath($targetRel, __DIR__);
        $rootReal = realpath(__DIR__);
        $normRel = ($targetAbs !== null) ? alicmsFmNormalizeRel($targetAbs, __DIR__) : '';

        if ($targetAbs === null || !file_exists($targetAbs) || $targetAbs === $rootReal) {
            $errorNotice = 'Объект для удаления не найден.';
        } elseif (in_array($normRel, $fmProtectedCore, true)) {
            $errorNotice = 'Системный файл config.php защищён от удаления.';
        } elseif (alicmsFmDeleteRecursive($targetAbs, __DIR__)) {
            $notice = 'Объект «' . basename($targetAbs) . '» удалён.';
        } else {
            $errorNotice = 'Не удалось удалить объект.';
        }
        $tab = 'files';
    }

    if (isset($_POST['fm_bulk_delete']) && !empty($_POST['fm_selected']) && is_array($_POST['fm_selected'])) {
        $rootReal = realpath(__DIR__);
        $deletedCnt = 0;
        foreach ($_POST['fm_selected'] as $selRel) {
            $tAbs = alicmsFmResolvePath((string)$selRel, __DIR__);
            if ($tAbs === null || !file_exists($tAbs) || $tAbs === $rootReal) continue;
            $nRel = alicmsFmNormalizeRel($tAbs, __DIR__);
            if (in_array($nRel, $fmProtectedCore, true)) continue;
            if (alicmsFmDeleteRecursive($tAbs, __DIR__)) {
                $deletedCnt++;
            }
        }
        if ($deletedCnt > 0) {
            $notice = 'Удалено выбранных объектов: ' . $deletedCnt . '.';
        } else {
            $errorNotice = 'Не удалось удалить выбранные объекты (или они защищены).';
        }
        $tab = 'files';
    }
}

$settings = [];
$pages = [];
$categories = [];
$products = [];
$mediaFiles = [];
$orders = [];
$selectedPageId = (int)($_GET['page_id'] ?? 1);
$selectedPage = null;
$selectedPageBlocks = [];

if ($isAdminLoggedIn) {
    foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $row) {
        $settings[$row['setting_key']] = $row['setting_val'];
    }
    $pages = $pdo->query("SELECT * FROM pages ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($pages as $pg) {
        if ((int)$pg['id'] === $selectedPageId) {
            $selectedPage = $pg;
            break;
        }
    }
    if (!$selectedPage && !empty($pages)) {
        $selectedPage = $pages[0];
        $selectedPageId = (int)$selectedPage['id'];
    }
    if ($selectedPage) {
        $bSt = $pdo->prepare("SELECT * FROM page_blocks WHERE page_id = ? ORDER BY sort_order ASC, id ASC");
        $bSt->execute([$selectedPageId]);
        $selectedPageBlocks = $bSt->fetchAll(PDO::FETCH_ASSOC);
    }
    $categories = $pdo->query("SELECT * FROM categories ORDER BY sort_order ASC")->fetchAll(PDO::FETCH_ASSOC);
    $products = $pdo->query("SELECT * FROM products ORDER BY id DESC LIMIT 40")->fetchAll(PDO::FETCH_ASSOC);
    $mediaFiles = $pdo->query("SELECT * FROM media_files ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC);
    $orders = $pdo->query("SELECT * FROM orders ORDER BY id DESC LIMIT 50")->fetchAll(PDO::FETCH_ASSOC);
}
?>
<!doctype html>
<html lang="<?= htmlspecialchars($CURRENT_LANG) ?>">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AliCMS v5.8.3 — <?= t('Панель администратора') ?></title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
  <style>
    body { background: #121417; font-family: 'Inter', system-ui, sans-serif; }
    .admin-login-card { max-width: 440px; border-radius: 20px; background: #1c1f24; color: #fff; border: 1px solid #2d323b; }
    .form-control-dark { background: #121417; border-color: #2d323b; color: #fff; }
    .form-control-dark:focus { background: #121417; color: #fff; border-color: #ff4747; box-shadow: none; }
  </style>
</head>
<body>

<?php if (!$isAdminLoggedIn): ?>
  <div class="min-vh-100 d-flex flex-column justify-content-center align-items-center p-3">
    <div class="mb-3 d-flex gap-2">
      <?php foreach (['ru' => '🇷🇺 RU', 'en' => '🇬🇧 EN', 'ka' => '🇬🇪 KA', 'uk' => '🇺🇦 UK'] as $code => $label): ?>
        <a href="?lang=<?= $code ?>" class="btn btn-sm <?= $CURRENT_LANG === $code ? 'btn-danger' : 'btn-outline-secondary text-white' ?>"><?= $label ?></a>
      <?php endforeach; ?>
    </div>

    <div class="admin-login-card w-100 p-4 p-md-5 shadow-lg">
      <div class="text-center mb-4">
        <div class="d-inline-flex align-items-center justify-content-center bg-danger bg-opacity-10 text-danger rounded-circle mb-3" style="width:64px;height:64px;">
          <i class="bi bi-shield-lock-fill fs-2"></i>
        </div>
        <h4 class="fw-bold mb-1">Ali<span class="text-warning">CMS</span> Admin <span class="badge bg-secondary fs-6">v5.8.3</span></h4>
        <p class="text-secondary small mb-0"><?= t('Вход только для администратора системы') ?></p>
      </div>

      <?php if ($loginError): ?>
        <div class="alert alert-danger py-2 small"><?= htmlspecialchars($loginError) ?></div>
      <?php endif; ?>
      <?php if ($loginNotice): ?>
        <div class="alert alert-success py-2 small"><?= htmlspecialchars($loginNotice) ?></div>
      <?php endif; ?>

      <?php
        $adminResetTok = trim($_GET['reset_token'] ?? '');
        $adminAuthView = $adminResetTok !== '' ? 'reset' : (isset($_GET['master']) ? 'master' : (isset($_GET['forgot']) ? 'forgot' : 'login'));
      ?>

      <?php if ($adminAuthView === 'reset'):
        $tokCheck = alicmsValidatePasswordResetToken($pdo, $adminResetTok, 'admin', false);
      ?>
        <h6 class="fw-bold mb-3 text-warning"><i class="bi bi-key-fill"></i> Установка нового пароля администратора</h6>
        <?php if (empty($tokCheck['valid'])): ?>
          <div class="alert alert-danger py-2 small"><?= htmlspecialchars($tokCheck['error'] ?? 'Недействительный токен') ?></div>
          <a href="admin.php?forgot=1" class="btn btn-outline-light btn-sm w-100 rounded-pill">Запросить новую ссылку</a>
        <?php else: ?>
          <form method="post">
            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
            <input type="hidden" name="reset_token" value="<?= htmlspecialchars($adminResetTok) ?>">
            <div class="mb-3">
              <label class="form-label small text-secondary">Новый пароль (минимум 6 символов)</label>
              <input type="password" name="new_password" class="form-control form-control-dark py-2" minlength="6" required autofocus>
            </div>
            <div class="mb-4">
              <label class="form-label small text-secondary">Подтвердите новый пароль</label>
              <input type="password" name="new_password_confirm" class="form-control form-control-dark py-2" minlength="6" required>
            </div>
            <button type="submit" name="admin_reset_confirm" class="btn btn-danger w-100 py-2 fw-bold rounded-pill">Сохранить новый пароль</button>
          </form>
        <?php endif; ?>
        <div class="text-center mt-3"><a href="admin.php" class="text-secondary small text-decoration-none">← Вернуться ко входу</a></div>

      <?php elseif ($adminAuthView === 'forgot'): ?>
        <h6 class="fw-bold mb-2 text-warning"><i class="bi bi-envelope-paper-fill"></i> Восстановление пароля по Email</h6>
        <p class="text-secondary small mb-3">Укажите Email администратора — мы отправим одноразовую ссылку для сброса пароля.</p>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
          <div class="mb-3">
            <label class="form-label small text-secondary"><?= t('Email администратора') ?></label>
            <input type="email" name="recovery_email" class="form-control form-control-dark py-2" required autofocus>
          </div>
          <button type="submit" name="admin_forgot_request" class="btn btn-danger w-100 py-2 fw-bold rounded-pill mb-2">Отправить ссылку сброса</button>
        </form>
        <div class="d-flex justify-content-between mt-3 small">
          <a href="admin.php" class="text-secondary text-decoration-none">← Ко входу</a>
          <a href="admin.php?master=1" class="text-warning text-decoration-none"><i class="bi bi-key"></i> Сброс по мастер-ключу</a>
        </div>

      <?php elseif ($adminAuthView === 'master'): ?>
        <h6 class="fw-bold mb-2 text-warning"><i class="bi bi-key-fill"></i> Аварийный сброс по мастер-ключу</h6>
        <p class="text-secondary small mb-3">Используйте резервный ключ <code>ALICMS-XXXX-...</code>, выданный при установке системы.</p>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
          <div class="mb-2">
            <label class="form-label small text-secondary"><?= t('Email администратора') ?></label>
            <input type="email" name="master_email" class="form-control form-control-dark py-2" required>
          </div>
          <div class="mb-2">
            <label class="form-label small text-secondary">Резервный мастер-ключ</label>
            <input type="text" name="master_key" class="form-control form-control-dark py-2 font-monospace" placeholder="ALICMS-XXXX-XXXX-..." required>
          </div>
          <div class="mb-2">
            <label class="form-label small text-secondary">Новый пароль (мин. 6 символов)</label>
            <input type="password" name="master_new_password" class="form-control form-control-dark py-2" minlength="6" required>
          </div>
          <div class="mb-3">
            <label class="form-label small text-secondary">Повторите новый пароль</label>
            <input type="password" name="master_new_password_confirm" class="form-control form-control-dark py-2" minlength="6" required>
          </div>
          <button type="submit" name="admin_master_reset" class="btn btn-warning text-dark w-100 py-2 fw-bold rounded-pill">Сбросить пароль по ключу</button>
        </form>
        <div class="text-center mt-3"><a href="admin.php" class="text-secondary small text-decoration-none">← Вернуться ко входу</a></div>

      <?php else: ?>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
          <div class="mb-3">
            <label class="form-label small text-secondary"><?= t('Email администратора') ?></label>
            <input type="email" name="email" class="form-control form-control-dark py-2" required autofocus>
          </div>
          <div class="mb-2">
            <label class="form-label small text-secondary"><?= t('Пароль') ?></label>
            <input type="password" name="password" class="form-control form-control-dark py-2" required>
          </div>
          <div class="d-flex justify-content-between align-items-center mb-4 small">
            <a href="admin.php?forgot=1" class="text-secondary text-decoration-none">Забыли пароль?</a>
            <a href="admin.php?master=1" class="text-warning text-decoration-none"><i class="bi bi-key"></i> Мастер-ключ</a>
          </div>
          <button type="submit" name="admin_login" class="btn btn-danger w-100 py-2 fw-bold rounded-pill">
            <i class="bi bi-box-arrow-in-right"></i> <?= t('Войти в панель управления') ?>
          </button>
        </form>
      <?php endif; ?>

      <div class="text-center mt-4 pt-3 border-top border-secondary border-opacity-25">
        <a href="index.php" class="text-secondary text-decoration-none small"><i class="bi bi-arrow-left"></i> <?= t('Вернуться на витрину магазина') ?></a>
      </div>
    </div>
  </div>
<?php else: ?>
  <div class="bg-light min-vh-100 text-dark">
    <nav class="navbar navbar-dark bg-dark px-4 py-3">
      <span class="navbar-brand fw-bold">Ali<span class="text-warning">CMS</span> v5.8.3 — <?= t('Панель администратора') ?></span>
      <div class="d-flex flex-wrap align-items-center gap-2">
        <?php foreach (['ru' => 'RU', 'en' => 'EN', 'ka' => 'KA', 'uk' => 'UK'] as $code => $label): ?>
          <a href="?tab=<?= urlencode($tab) ?>&page_id=<?= $selectedPageId ?>&lang=<?= $code ?>" class="btn btn-sm <?= $CURRENT_LANG === $code ? 'btn-danger' : 'btn-outline-light' ?>"><?= $label ?></a>
        <?php endforeach; ?>
        <a href="index.php" class="btn btn-sm btn-outline-warning ms-2"><?= t('Витрина') ?></a>
        <a href="?logout=1" class="btn btn-sm btn-outline-danger"><?= t('Выйти') ?></a>
      </div>
    </nav>

    <div class="container py-4">
      <?php if ($notice): ?>
        <div class="alert alert-success alert-dismissible fade show"><?= htmlspecialchars($notice) ?><button type="button" class="btn-close" data-bs-dismiss="alert"></button></div>
      <?php endif; ?>
      <?php if ($errorNotice): ?>
        <div class="alert alert-danger alert-dismissible fade show"><?= htmlspecialchars($errorNotice) ?><button type="button" class="btn-close" data-bs-dismiss="alert"></button></div>
      <?php endif; ?>

      <!-- Навигационные вкладки админ-панели -->
      <div class="d-flex flex-wrap gap-2 mb-4">
        <a href="?tab=builder&page_id=<?= $selectedPageId ?>" class="btn rounded-pill <?= $tab === 'builder' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-bricks"></i> <?= t('Конструктор страниц') ?></a>
        <a href="?tab=header_footer" class="btn rounded-pill <?= $tab === 'header_footer' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-layout-navbar"></i> <?= t('Шапка и подвал') ?></a>
        <a href="?tab=design" class="btn rounded-pill <?= $tab === 'design' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-palette"></i> <?= t('Дизайн и темы') ?></a>
        <a href="?tab=catalog" class="btn rounded-pill <?= $tab === 'catalog' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-box-seam"></i> <?= t('Каталог и категории') ?></a>
        <a href="?tab=media" class="btn rounded-pill <?= $tab === 'media' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-cloud-arrow-up"></i> <?= t('Медиафайлы') ?></a>
        <a href="?tab=payments" class="btn rounded-pill <?= $tab === 'payments' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-credit-card"></i> <?= t('Настройки оплаты') ?></a>
        <a href="?tab=orders" class="btn rounded-pill <?= $tab === 'orders' ? 'btn-danger fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-receipt"></i> <?= t('Заказы') ?> (<?= count($orders) ?>)</a>
        <a href="?tab=security" class="btn rounded-pill <?= $tab === 'security' ? 'btn-dark fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-shield-lock-fill text-danger"></i> <?= t('Безопасность') ?></a>
        <a href="?tab=backups" class="btn rounded-pill <?= $tab === 'backups' ? 'btn-primary fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-cloud-check-fill text-primary"></i> <?= t('Бэкапы и восстановление') ?></a>
        <a href="?tab=files" class="btn rounded-pill <?= $tab === 'files' ? 'btn-dark fw-bold' : 'btn-white bg-white border' ?>"><i class="bi bi-folder2-open text-warning"></i> <?= t('Файловый менеджер') ?></a>
      </div>

      <?php if ($tab === 'builder'):
        $vHeaderBlocks = $pdo->query("SELECT * FROM layout_blocks WHERE area = 'header' ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
        $vFooterBlocks = $pdo->query("SELECT * FROM layout_blocks WHERE area = 'footer' ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
        $blockIcons = [
            'hero_banner' => 'bi-megaphone-fill text-danger',
            'category_menu' => 'bi-list-nested text-primary',
            'product_sort' => 'bi-arrow-down-up text-warning',
            'category_slider' => 'bi-images text-primary',
            'search_bar' => 'bi-search text-info',
            'product_grid' => 'bi-grid-3x3-gap-fill text-success',
            'rich_text' => 'bi-file-text-fill text-secondary',
            'payment_info' => 'bi-credit-card-2-front-fill text-warning',
            'promo_cards' => 'bi-stars text-danger',
            'logo' => 'bi-badge-tm-fill text-danger',
            'nav_menu' => 'bi-list-ul text-primary',
            'user_cart' => 'bi-cart-check-fill text-success',
            'socials' => 'bi-share-fill text-info',
            'lang_theme' => 'bi-translate text-danger',
            'contacts_pay' => 'bi-wallet2 text-warning',
            'custom_text' => 'bi-fonts text-secondary',
        ];
      ?>
        <!-- ВИЗУАЛЬНЫЙ DRAG-AND-DROP КОНСТРУКТОР ВСЕХ ЧАСТЕЙ И СТРАНИЦ САЙТА -->
        <style>
          .vb-canvas { background: #eef1f5; border: 2px dashed #cbd5e1; border-radius: 18px; padding: 18px; }
          .vb-zone { background: #fff; border-radius: 14px; padding: 14px; border: 1px solid #dee2e6; margin-bottom: 18px; }
          .vb-zone-header { background: #f8fafc; border-left: 4px solid #0d6efd; }
          .vb-zone-body { background: #ffffff; border-left: 4px solid #ff4747; }
          .vb-zone-footer { background: #1e293b; color: #fff; border-left: 4px solid #f59e0b; }
          .vb-draggable { cursor: grab; transition: transform .15s, box-shadow .15s, border-color .15s; user-select: none; }
          .vb-draggable:active { cursor: grabbing; }
          .vb-draggable.dragging { opacity: 0.45; transform: scale(0.98); }
          .vb-draggable.drag-over { border: 2px dashed #ff4747 !important; }
          .vb-block-card { border: 1px solid #dee2e6; border-radius: 12px; padding: 12px; background: #fff; color: #191919; height: 100%; position: relative; }
          .vb-block-card:hover { border-color: #ff4747; box-shadow: 0 6px 18px rgba(0,0,0,.08); }
          .vb-palette-item { cursor: grab; border: 1px solid #dee2e6; border-radius: 10px; padding: 8px 10px; background: #fff; font-size: 12px; font-weight: 600; display: flex; align-items: center; gap: 8px; transition: .15s; }
          .vb-palette-item:hover { border-color: #ff4747; background: #fff5f5; transform: translateX(3px); }
        </style>

        <div class="row g-4">
          <!-- ЛЕВАЯ ПАНЕЛЬ: ВЫБОР СТРАНИЦЫ, СОЗДАНИЕ НОВОЙ И ПАЛИТРА БЛОКОВ ДЛЯ ПЕРЕТАСКИВАНИЯ -->
          <div class="col-lg-3">
            <div class="card border-0 shadow-sm rounded-4 mb-3">
              <div class="card-body p-3">
                <h6 class="fw-bold mb-2"><i class="bi bi-file-earmark-richtext text-danger"></i> Страницы сайта</h6>
                <div class="list-group list-group-flush mb-3">
                  <?php foreach ($pages as $pg): ?>
                    <a href="?tab=builder&page_id=<?= $pg['id'] ?>" class="list-group-item list-group-item-action rounded-3 mb-1 py-2 px-3 d-flex justify-content-between align-items-center <?= (int)$pg['id'] === $selectedPageId ? 'active bg-danger border-danger' : '' ?>">
                      <span class="small fw-semibold text-truncate"><?= htmlspecialchars(tField($pg, 'title', $CURRENT_LANG, $pdo)) ?></span>
                      <small class="opacity-75">/<?= htmlspecialchars($pg['slug']) ?></small>
                    </a>
                  <?php endforeach; ?>
                </div>

                <form method="post" class="border-top pt-2">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="small fw-bold mb-1">+ Новая страница</div>
                  <input name="page_title" class="form-control form-control-sm mb-1" placeholder="Название (автоперевод)" required>
                  <input name="page_slug" class="form-control form-control-sm mb-2" placeholder="slug-url (латиница)" required>
                  <button type="submit" name="create_page" class="btn btn-dark btn-sm w-100 rounded-pill">Создать страницу</button>
                </form>
              </div>
            </div>

            <!-- ПАЛИТРА БЛОКОВ (ПЕРЕТАЩИТЕ В ХОЛСТ ИЛИ НАЖМИТЕ +) -->
            <div class="card border-0 shadow-sm rounded-4">
              <div class="card-body p-3">
                <h6 class="fw-bold mb-1"><i class="bi bi-hand-index-thumb text-danger"></i> Палитра блоков</h6>
                <p class="text-muted" style="font-size:11px;">Перетащите блок в нужную зону холста справа или нажмите «+»</p>

                <div class="small fw-bold text-primary mb-1">Блоки страницы (/<?= htmlspecialchars($selectedPage['slug'] ?? 'home') ?>)</div>
                <div class="d-flex flex-column gap-1 mb-3">
                  <?php
                    $pagePalette = [
                      'category_menu' => 'Боковое меню категорий',
                      'product_sort' => 'Сортировка товаров',
                      'hero_banner' => 'Промо-баннер (Hero)',
                      'category_slider' => 'Слайдер категорий с фото',
                      'search_bar' => 'Строка поиска товаров',
                      'product_grid' => 'Сетка товаров каталога',
                      'rich_text' => 'Текстовый блок',
                      'payment_info' => 'Блок способов оплаты',
                    ];
                    foreach ($pagePalette as $pType => $pLabel):
                  ?>
                    <div class="vb-palette-item" draggable="true" data-new-zone="page" data-new-type="<?= $pType ?>" data-new-title="<?= htmlspecialchars($pLabel) ?>">
                      <i class="bi <?= $blockIcons[$pType] ?? 'bi-box' ?>"></i>
                      <span class="flex-grow-1"><?= $pLabel ?></span>
                      <button type="button" class="btn btn-xs btn-outline-danger py-0 px-1" onclick="quickAddBlock('page','<?= $pType ?>','<?= htmlspecialchars($pLabel, ENT_QUOTES) ?>')">+</button>
                    </div>
                  <?php endforeach; ?>
                </div>

                <div class="small fw-bold text-warning mb-1">Блоки Шапки / Подвала</div>
                <div class="d-flex flex-column gap-1">
                  <?php
                    $layoutPalette = [
                      'logo' => 'Логотип сайта',
                      'search_bar' => 'Строка поиска',
                      'nav_menu' => 'Меню страниц',
                      'user_cart' => 'Корзина и Вход',
                      'socials' => 'Ярлыки соцсетей',
                      'lang_theme' => 'Переключатель языков (RU/EN/KA/UK)',
                      'contacts_pay' => 'Контакты и логотипы оплаты',
                      'custom_text' => 'Произвольный текст',
                    ];
                    foreach ($layoutPalette as $lType => $lLabel):
                  ?>
                    <div class="vb-palette-item" draggable="true" data-new-zone="layout" data-new-type="<?= $lType ?>" data-new-title="<?= htmlspecialchars($lLabel) ?>">
                      <i class="bi <?= $blockIcons[$lType] ?? 'bi-box' ?>"></i>
                      <span class="flex-grow-1"><?= $lLabel ?></span>
                      <div class="btn-group btn-group-sm">
                        <button type="button" class="btn btn-outline-primary py-0 px-1" title="В шапку" onclick="quickAddBlock('header','<?= $lType ?>','<?= htmlspecialchars($lLabel, ENT_QUOTES) ?>')">H+</button>
                        <button type="button" class="btn btn-outline-warning py-0 px-1" title="В подвал" onclick="quickAddBlock('footer','<?= $lType ?>','<?= htmlspecialchars($lLabel, ENT_QUOTES) ?>')">F+</button>
                      </div>
                    </div>
                  <?php endforeach; ?>
                </div>
              </div>
            </div>
          </div>

          <!-- ПРАВАЯ ПАНЕЛЬ: ИНТЕРАКТИВНЫЙ ВИЗУАЛЬНЫЙ ХОЛСТ ВСЕГО САЙТА (ШАПКА + СТРАНИЦА + ПОДВАЛ) -->
          <div class="col-lg-9">
            <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
              <div>
                <h4 class="fw-bold mb-0"><i class="bi bi-magic text-danger"></i> Визуальный редактор всего сайта</h4>
                <small class="text-muted">Перетаскивайте блоки мышью для смены порядка • Нажмите на любой блок для визуального редактирования текста, языков и размеров</small>
              </div>
              <div class="d-flex flex-wrap align-items-center gap-2">
                <span id="vb-save-status" class="badge bg-success-subtle text-success align-self-center d-none">✓ Порядок сохранён</span>
                <button type="button" id="vbTogglePreviewBtn" onclick="toggleInlinePagePreview()" class="btn btn-sm btn-primary rounded-pill px-3 fw-bold">
                  <i class="bi bi-display"></i> <span>Показать превью</span>
                </button>
                <button type="button" onclick="openFullPreviewModal()" class="btn btn-sm btn-outline-dark rounded-pill px-3 fw-semibold" title="Открыть превью в широком окне с выбором экрана и языка">
                  <i class="bi bi-arrows-fullscreen"></i> Превью в окне
                </button>
                <a href="index.php?slug=<?= urlencode($selectedPage['slug'] ?? 'home') ?>" target="_blank" class="btn btn-sm btn-danger rounded-pill px-3 fw-bold">
                  <i class="bi bi-box-arrow-up-right"></i> Открыть витрину
                </a>
              </div>
            </div>

            <!-- Настройки выбранной страницы в верхней полосе холста -->
            <?php if ($selectedPage): ?>
              <div class="card border-0 shadow-sm rounded-4 mb-3">
                <div class="card-body py-2 px-3">
                  <form method="post" class="row g-2 align-items-center">
                    <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                    <input type="hidden" name="page_id" value="<?= $selectedPageId ?>">
                    <div class="col-auto"><span class="badge bg-dark">/<?= htmlspecialchars($selectedPage['slug']) ?></span></div>
                    <div class="col"><input name="title_ru" class="form-control form-control-sm" value="<?= htmlspecialchars($selectedPage['title_ru']) ?>" placeholder="RU"></div>
                    <div class="col"><input name="title_en" class="form-control form-control-sm" value="<?= htmlspecialchars($selectedPage['title_en']) ?>" placeholder="EN"></div>
                    <div class="col"><input name="title_ka" class="form-control form-control-sm" value="<?= htmlspecialchars($selectedPage['title_ka']) ?>" placeholder="KA"></div>
                    <div class="col"><input name="title_uk" class="form-control form-control-sm" value="<?= htmlspecialchars($selectedPage['title_uk']) ?>" placeholder="UK"></div>
                    <div class="col-auto">
                      <label class="small"><input type="checkbox" name="show_in_menu" <?= $selectedPage['show_in_menu'] ? 'checked' : '' ?>> В меню</label>
                    </div>
                    <div class="col-auto">
                      <input type="hidden" name="sort_order" value="<?= (int)$selectedPage['sort_order'] ?>">
                      <button type="submit" name="update_page" class="btn btn-dark btn-sm rounded-pill px-3">Сохранить</button>
                      <?php if (!$selectedPage['is_system']): ?>
                        <button type="submit" name="delete_page" class="btn btn-outline-danger btn-sm rounded-pill" onclick="return confirm('Удалить страницу?')"><i class="bi bi-trash"></i></button>
                      <?php endif; ?>
                    </div>
                  </form>
                </div>
              </div>
            <?php endif; ?>

            <!-- ПАНЕЛЬ ЖИВОГО ПРЕВЬЮ РЕДАКТИРУЕМОЙ СТРАНИЦЫ (ПРЯМО В КОНСТРУКТОРЕ) -->
            <div id="vb-inline-preview-box" class="card border-0 shadow-sm rounded-4 mb-3 d-none overflow-hidden">
              <div class="card-header bg-dark text-white py-2 px-3 d-flex flex-wrap justify-content-between align-items-center gap-2">
                <div class="d-flex align-items-center gap-2">
                  <span class="badge bg-success">LIVE PREVIEW</span>
                  <span class="small fw-semibold">Страница: /<?= htmlspecialchars($selectedPage['slug'] ?? 'home') ?></span>
                </div>
                <div class="d-flex flex-wrap align-items-center gap-2">
                  <div class="btn-group btn-group-sm" role="group" aria-label="Размер экрана превью">
                    <button type="button" class="btn btn-outline-light active" data-vp="100%" onclick="setPreviewViewport(this, '100%', 'inline')"><i class="bi bi-laptop"></i> Десктоп</button>
                    <button type="button" class="btn btn-outline-light" data-vp="768px" onclick="setPreviewViewport(this, '768px', 'inline')"><i class="bi bi-tablet"></i> Планшет</button>
                    <button type="button" class="btn btn-outline-light" data-vp="390px" onclick="setPreviewViewport(this, '390px', 'inline')"><i class="bi bi-phone"></i> Смартфон</button>
                  </div>
                  <select id="vbInlineLangSelect" class="form-select form-select-sm bg-secondary text-white border-0" style="width:auto;" onchange="reloadPagePreviewFrames()">
                    <option value="ru" <?= $CURRENT_LANG === 'ru' ? 'selected' : '' ?>>🇷🇺 RU</option>
                    <option value="en" <?= $CURRENT_LANG === 'en' ? 'selected' : '' ?>>🇬🇧 EN</option>
                    <option value="ka" <?= $CURRENT_LANG === 'ka' ? 'selected' : '' ?>>🇬🇪 KA</option>
                    <option value="uk" <?= $CURRENT_LANG === 'uk' ? 'selected' : '' ?>>🇺🇦 UK</option>
                  </select>
                  <button type="button" class="btn btn-sm btn-outline-light" onclick="reloadPagePreviewFrames()" title="Обновить превью">
                    <i class="bi bi-arrow-clockwise"></i>
                  </button>
                  <button type="button" class="btn btn-sm btn-danger" onclick="toggleInlinePagePreview(false)">
                    <i class="bi bi-x-lg"></i> Скрыть
                  </button>
                </div>
              </div>
              <div class="card-body p-2 bg-secondary-subtle d-flex justify-content-center">
                <iframe id="vbInlinePreviewFrame"
                        data-base-url="index.php?slug=<?= urlencode($selectedPage['slug'] ?? 'home') ?>"
                        src="about:blank"
                        style="width:100%; height:640px; border:1px solid #cbd5e1; border-radius:10px; background:#fff; transition:width .25s ease;"></iframe>
              </div>
            </div>

            <div class="vb-canvas" id="vb-editor-canvas">
              <!-- ЗОНА 1: ШАПКА САЙТА (HEADER — ВСЕ БЛОКИ В ОДНУ ГОРИЗОНТАЛЬНУЮ СТРОКУ С АВТО-ВЕРТИКАЛЬНОЙ СИММЕТРИЕЙ) -->
              <?php
                $vbHeaderColsCnt = max(0, min(8, (int)($settings['header_cols_count'] ?? 0)));
                $vbHeaderAutoV   = ($settings['header_auto_vertical'] ?? '1') === '1';
                $vbHeaderH       = max(64, min(320, (int)($settings['header_height_px'] ?? 132)));
                $vbSingleHdr     = alicmsBuildSingleRowHeader($vHeaderBlocks, 0, $vbHeaderH);
                $vbSlotH         = (int)$vbSingleHdr['slot_h'];
              ?>
              <div class="vb-zone vb-zone-header">
                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
                  <div class="d-flex align-items-center gap-2">
                    <span class="badge bg-primary"><i class="bi bi-window-dock"></i> ШАПКА САЙТА (1 строка)</span>
                    <span class="badge bg-light text-dark border">Высота слота: <?= $vbSlotH ?>px</span>
                  </div>
                  <form method="post" class="d-flex flex-wrap align-items-center gap-2">
                    <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                    <label class="small fw-semibold text-dark mb-0">Блоков в строке:</label>
                    <select name="header_cols_count" class="form-select form-select-sm" style="width:auto;">
                      <option value="0" <?= $vbHeaderColsCnt === 0 ? 'selected' : '' ?>>Все в 1 строку (<?= count($vHeaderBlocks) ?>)</option>
                      <?php for ($hc = 1; $hc <= 8; $hc++): ?>
                        <option value="<?= $hc ?>" <?= $vbHeaderColsCnt === $hc ? 'selected' : '' ?>><?= $hc ?> <?= $hc === 1 ? 'блок' : ($hc <= 4 ? 'блока' : 'блоков') ?></option>
                      <?php endfor; ?>
                    </select>
                    <label class="small fw-semibold text-dark mb-0">Высота (px):</label>
                    <input type="number" name="header_height_px" value="<?= $vbHeaderH ?>" min="64" max="320" class="form-control form-control-sm" style="width:72px;">
                    <div class="form-check form-switch mb-0">
                      <input class="form-check-input" type="checkbox" name="header_auto_vertical" id="vbHdrAutoV" <?= $vbHeaderAutoV ? 'checked' : '' ?>>
                      <label class="form-check-label small" for="vbHdrAutoV">Авто-симметрия по вертикали</label>
                    </div>
                    <button type="submit" name="save_header_row_layout" class="btn btn-xs btn-primary py-1 px-2 rounded-pill fw-semibold">Применить</button>
                    <a href="?tab=header_footer" class="small text-decoration-none ms-1">Все настройки →</a>
                  </form>
                </div>

                <!-- Горизонтальная однострочная сетка блоков шапки -->
                <div class="d-flex flex-nowrap align-items-stretch gap-2 overflow-auto pb-1 vb-dropzone" data-zone="header">
                  <?php foreach ($vHeaderBlocks as $hIdx => $hb):
                    $isWithinLimit = ($vbHeaderColsCnt === 0 || $hIdx < $vbHeaderColsCnt) && $hb['is_active'] && ((int)$hb['col_width'] > 0);
                    $flexWeight = max(1, (int)$hb['col_width']);
                  ?>
                    <div class="vb-draggable" draggable="true" data-id="<?= $hb['id'] ?>"
                         style="flex: <?= $flexWeight ?> 1 0; min-width: 145px;">
                      <div class="vb-block-card d-flex flex-column justify-content-between <?= $isWithinLimit ? '' : 'opacity-50' ?>"
                           style="<?= $vbHeaderAutoV ? 'min-height:' . max(76, min(140, $vbSlotH)) . 'px;' : '' ?>">
                        <div>
                          <div class="d-flex justify-content-between align-items-center mb-1">
                            <span class="small fw-bold text-truncate"><i class="bi bi-grip-vertical text-muted"></i> <i class="bi <?= $blockIcons[$hb['block_type']] ?? 'bi-box' ?>"></i> <?= htmlspecialchars($hb['block_type']) ?></span>
                            <span class="badge bg-light text-dark border"><?= (int)$hb['col_width'] ?>/12</span>
                          </div>
                          <div class="small text-muted text-truncate mb-2"><?= htmlspecialchars(tField($hb, 'title', $CURRENT_LANG, $pdo) ?: $hb['block_type']) ?></div>
                        </div>
                        <div class="d-flex gap-1 mt-auto">
                          <button type="button" class="btn btn-xs btn-outline-primary py-0 px-2 small"
                            onclick='openLayoutEditor(<?= json_encode($hb, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>)'>
                            <i class="bi bi-pencil-square"></i> Изменить
                          </button>
                          <form method="post" class="d-inline">
                            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                            <input type="hidden" name="layout_block_id" value="<?= $hb['id'] ?>">
                            <button type="submit" name="delete_layout_block" class="btn btn-xs btn-outline-danger py-0 px-2 small"><i class="bi bi-trash"></i></button>
                          </form>
                        </div>
                      </div>
                    </div>
                  <?php endforeach; ?>
                </div>
              </div>

              <!-- ЗОНА 2: КОНТЕНТ ТЕКУЩЕЙ СТРАНИЦЫ (ТОЧНАЯ 1-В-1 СТРУКТУРА РЕАЛЬНОЙ СТРАНИЦЫ: ЛЕВАЯ КОЛОНКА + ЦЕНТР + ПРАВАЯ КОЛОНКА) -->
              <?php
                $vbLayout = alicmsBuildPageColumns($selectedPageBlocks, true, true);
                $vbLeftBlocks  = $vbLayout['left_blocks'];
                $vbRightBlocks = $vbLayout['right_blocks'];
                $vbMainBlocks  = $vbLayout['main_blocks'];
                $vbLeftW       = $vbLayout['left_w'];
                $vbRightW      = $vbLayout['right_w'];
                $vbMainW       = $vbLayout['main_w'];
              ?>
              <div class="vb-zone vb-zone-body">
                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
                  <span class="badge bg-danger"><i class="bi bi-layers-fill"></i> МАКЕТ СТРАНИЦЫ: <?= htmlspecialchars(tField($selectedPage, 'title', $CURRENT_LANG, $pdo)) ?> (соответствует реальному виду витрины)</span>
                  <span class="small text-muted">
                    Сетка:
                    <?php if ($vbLeftW > 0): ?><span class="badge bg-primary-subtle text-primary">Левая панель <?= $vbLeftW ?>/12</span><?php endif; ?>
                    <span class="badge bg-danger-subtle text-danger">Контент <?= $vbMainW ?>/12</span>
                    <?php if ($vbRightW > 0): ?><span class="badge bg-info-subtle text-info">Правая панель <?= $vbRightW ?>/12</span><?php endif; ?>
                  </span>
                </div>

                <div class="row g-3 align-items-start">
                  <!-- ЛЕВАЯ БОКОВАЯ ПАНЕЛЬ (реальное расположение слева от контента) -->
                  <div class="col-12 col-lg-<?= $vbLeftW > 0 ? $vbLeftW : 3 ?>">
                    <div class="p-2 rounded-3 border <?= $vbLeftW > 0 ? 'bg-primary-subtle bg-opacity-25 border-primary' : 'bg-light border-dashed opacity-75' ?>">
                      <div class="d-flex justify-content-between align-items-center mb-2 px-1">
                        <span class="fw-bold text-primary" style="font-size:11px;"><i class="bi bi-layout-sidebar"></i> ЛЕВАЯ ПАНЕЛЬ <?= $vbLeftW > 0 ? "({$vbLeftW}/12)" : '(пусто)' ?></span>
                      </div>
                      <div class="d-flex flex-column gap-2 vb-dropzone" data-zone="page_left" style="min-height: 74px;">
                        <?php foreach ($vbLeftBlocks as $blk):
                          $pbW = max(0, min(12, (int)($blk['col_width'] ?? 3)));
                        ?>
                          <div class="vb-draggable" draggable="true" data-id="<?= $blk['id'] ?>" data-block-type="<?= htmlspecialchars($blk['block_type']) ?>">
                            <div class="vb-block-card p-2 <?= ($blk['is_active'] && $pbW > 0) ? '' : 'opacity-50' ?>">
                              <div class="d-flex justify-content-between align-items-center mb-1">
                                <span class="fw-bold" style="font-size:11px;"><i class="bi bi-grip-vertical text-muted"></i> <i class="bi <?= $blockIcons[$blk['block_type']] ?? 'bi-box' ?>"></i> <?= htmlspecialchars(tField($blk, 'title', $CURRENT_LANG, $pdo) ?: $blk['block_type']) ?></span>
                                <span class="badge bg-primary-subtle text-primary" style="font-size:10px;"><?= $pbW ?>/12</span>
                              </div>
                              <div class="text-muted mb-2" style="font-size:10px;"><code><?= htmlspecialchars($blk['block_type']) ?></code> • Слева</div>
                              <div class="d-flex gap-1">
                                <button type="button" class="btn btn-xs btn-outline-dark py-0 px-2" style="font-size:11px;"
                                  onclick='openPageBlockEditor(<?= json_encode($blk, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>)'>
                                  <i class="bi bi-pencil-fill"></i> Настроить
                                </button>
                                <form method="post" class="d-inline">
                                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                                  <input type="hidden" name="block_id" value="<?= $blk['id'] ?>">
                                  <button type="submit" name="delete_block" class="btn btn-xs btn-outline-danger py-0 px-2" style="font-size:11px;"><i class="bi bi-trash"></i></button>
                                </form>
                              </div>
                            </div>
                          </div>
                        <?php endforeach; ?>
                        <?php if (empty($vbLeftBlocks)): ?>
                          <div class="text-center text-muted py-3 px-2" style="font-size:11px;">
                            Перетащите сюда «Меню категорий» или «Сортировку» для показа слева
                          </div>
                        <?php endif; ?>
                      </div>
                    </div>
                  </div>

                  <!-- ЦЕНТРАЛЬНАЯ ОБЛАСТЬ КОНТЕНТА СТРАНИЦЫ -->
                  <div class="col-12 col-lg-<?= $vbLeftW > 0 ? $vbMainW : ($vbRightW > 0 ? (9 - $vbRightW) : 9) ?>">
                    <div class="p-2 rounded-3 border bg-white">
                      <div class="d-flex justify-content-between align-items-center mb-2 px-1">
                        <span class="fw-bold text-danger" style="font-size:11px;"><i class="bi bi-window"></i> ОСНОВНОЙ ЛИСТ СТРАНИЦЫ (<?= $vbMainW ?>/12)</span>
                        <span class="text-muted" style="font-size:11px;">Блоков: <?= count($vbMainBlocks) ?></span>
                      </div>
                      <div class="row g-2 vb-dropzone" data-zone="page_main" style="min-height: 90px;">
                        <?php foreach ($vbMainBlocks as $blk):
                          $pbW = max(0, min(12, (int)($blk['col_width'] ?? 12)));
                          $previewCols = $pbW === 0 ? 12 : max(4, $pbW);
                        ?>
                          <div class="col-12 col-md-<?= $previewCols ?> vb-draggable" draggable="true" data-id="<?= $blk['id'] ?>" data-block-type="<?= htmlspecialchars($blk['block_type']) ?>">
                            <div class="vb-block-card d-flex flex-wrap justify-content-between align-items-center gap-2 <?= ($blk['is_active'] && $pbW > 0) ? '' : 'opacity-50' ?>">
                              <div class="d-flex align-items-center gap-2">
                                <i class="bi bi-grip-vertical fs-5 text-muted"></i>
                                <i class="bi <?= $blockIcons[$blk['block_type']] ?? 'bi-box' ?> fs-5"></i>
                                <div>
                                  <div class="fw-bold small">
                                    <?= htmlspecialchars(tField($blk, 'title', $CURRENT_LANG, $pdo) ?: $blk['block_type']) ?>
                                    <span class="badge bg-light text-dark border ms-1"><?= htmlspecialchars($blk['block_type']) ?></span>
                                    <span class="badge <?= $pbW === 0 ? 'bg-secondary' : 'bg-danger-subtle text-danger' ?> ms-1"><?= $pbW ?>/12</span>
                                  </div>
                                  <div class="text-muted text-truncate" style="max-width:320px;font-size:12px;"><?= htmlspecialchars(tField($blk, 'content', $CURRENT_LANG, $pdo)) ?></div>
                                </div>
                              </div>
                              <div class="d-flex gap-1">
                                <button type="button" class="btn btn-sm btn-outline-dark rounded-pill px-3"
                                  onclick='openPageBlockEditor(<?= json_encode($blk, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>)'>
                                  <i class="bi bi-pencil-fill"></i> Редактировать блок
                                </button>
                                <form method="post" class="d-inline">
                                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                                  <input type="hidden" name="block_id" value="<?= $blk['id'] ?>">
                                  <button type="submit" name="delete_block" class="btn btn-sm btn-outline-danger rounded-pill"><i class="bi bi-trash"></i></button>
                                </form>
                              </div>
                            </div>
                          </div>
                        <?php endforeach; ?>
                      </div>
                    </div>
                  </div>

                  <!-- ПРАВАЯ БОКОВАЯ ПАНЕЛЬ (если добавлены боковые блоки справа) -->
                  <?php if ($vbRightW > 0): ?>
                    <div class="col-12 col-lg-<?= $vbRightW ?>">
                      <div class="p-2 rounded-3 border bg-info-subtle bg-opacity-25 border-info">
                        <div class="d-flex justify-content-between align-items-center mb-2 px-1">
                          <span class="fw-bold text-info-emphasis" style="font-size:11px;"><i class="bi bi-layout-sidebar-reverse"></i> ПРАВАЯ ПАНЕЛЬ (<?= $vbRightW ?>/12)</span>
                        </div>
                        <div class="d-flex flex-column gap-2 vb-dropzone" data-zone="page_right" style="min-height: 74px;">
                          <?php foreach ($vbRightBlocks as $blk):
                            $pbW = max(0, min(12, (int)($blk['col_width'] ?? 3)));
                          ?>
                            <div class="vb-draggable" draggable="true" data-id="<?= $blk['id'] ?>" data-block-type="<?= htmlspecialchars($blk['block_type']) ?>">
                              <div class="vb-block-card p-2 <?= ($blk['is_active'] && $pbW > 0) ? '' : 'opacity-50' ?>">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                  <span class="fw-bold" style="font-size:11px;"><i class="bi bi-grip-vertical text-muted"></i> <i class="bi <?= $blockIcons[$blk['block_type']] ?? 'bi-box' ?>"></i> <?= htmlspecialchars(tField($blk, 'title', $CURRENT_LANG, $pdo) ?: $blk['block_type']) ?></span>
                                  <span class="badge bg-info-subtle text-info-emphasis" style="font-size:10px;"><?= $pbW ?>/12</span>
                                </div>
                                <div class="text-muted mb-2" style="font-size:10px;"><code><?= htmlspecialchars($blk['block_type']) ?></code> • Справа</div>
                                <div class="d-flex gap-1">
                                  <button type="button" class="btn btn-xs btn-outline-dark py-0 px-2" style="font-size:11px;"
                                    onclick='openPageBlockEditor(<?= json_encode($blk, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>)'>
                                    <i class="bi bi-pencil-fill"></i> Настроить
                                  </button>
                                  <form method="post" class="d-inline">
                                    <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                                    <input type="hidden" name="block_id" value="<?= $blk['id'] ?>">
                                    <button type="submit" name="delete_block" class="btn btn-xs btn-outline-danger py-0 px-2" style="font-size:11px;"><i class="bi bi-trash"></i></button>
                                  </form>
                                </div>
                              </div>
                            </div>
                          <?php endforeach; ?>
                        </div>
                      </div>
                    </div>
                  <?php endif; ?>
                </div>
              </div>

              <!-- ЗОНА 3: ПОДВАЛ САЙТА (FOOTER) -->
              <div class="vb-zone vb-zone-footer">
                <div class="d-flex justify-content-between align-items-center mb-2">
                  <span class="badge bg-warning text-dark"><i class="bi bi-layout-text-window-reverse"></i> ПОДВАЛ САЙТА (FOOTER) — перетаскивайте блоки</span>
                  <a href="?tab=header_footer" class="small text-warning text-decoration-none">Логотип подвала, контакты и соцсети →</a>
                </div>
                <div class="row g-2 vb-dropzone" data-zone="footer">
                  <?php foreach ($vFooterBlocks as $fb): ?>
                    <div class="col-12 col-md-<?= max(2, min(12, (int)$fb['col_width'])) ?> vb-draggable" draggable="true" data-id="<?= $fb['id'] ?>">
                      <div class="vb-block-card <?= $fb['is_active'] ? '' : 'opacity-50' ?>">
                        <div class="d-flex justify-content-between align-items-center mb-1">
                          <span class="small fw-bold"><i class="bi bi-grip-vertical text-muted"></i> <i class="bi <?= $blockIcons[$fb['block_type']] ?? 'bi-box' ?>"></i> <?= htmlspecialchars($fb['block_type']) ?></span>
                          <span class="badge bg-light text-dark border"><?= (int)$fb['col_width'] ?>/12</span>
                        </div>
                        <div class="small text-muted text-truncate mb-2"><?= htmlspecialchars(tField($fb, 'title', $CURRENT_LANG, $pdo) ?: $fb['block_type']) ?></div>
                        <div class="d-flex gap-1">
                          <button type="button" class="btn btn-xs btn-outline-primary py-0 px-2 small"
                            onclick='openLayoutEditor(<?= json_encode($fb, JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?>)'>
                            <i class="bi bi-pencil-square"></i> Изменить
                          </button>
                          <form method="post" class="d-inline">
                            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                            <input type="hidden" name="layout_block_id" value="<?= $fb['id'] ?>">
                            <button type="submit" name="delete_layout_block" class="btn btn-xs btn-outline-danger py-0 px-2 small"><i class="bi bi-trash"></i></button>
                          </form>
                        </div>
                      </div>
                    </div>
                  <?php endforeach; ?>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Скрытые формы для быстрого добавления перетаскиванием из палитры -->
        <form id="quickPageBlockForm" method="post" class="d-none">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
          <input type="hidden" name="page_id" value="<?= $selectedPageId ?>">
          <input type="hidden" name="block_type" id="qpb_type">
          <input type="hidden" name="block_title" id="qpb_title">
          <input type="hidden" name="block_content" id="qpb_content" value="">
          <input type="hidden" name="col_width" id="qpb_col_width" value="12">
          <input type="hidden" name="side_pos" id="qpb_side_pos" value="left">
          <input type="hidden" name="sort_order" value="99">
          <input type="hidden" name="add_block" value="1">
        </form>

        <form id="quickLayoutBlockForm" method="post" class="d-none">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
          <input type="hidden" name="area" id="qlb_area">
          <input type="hidden" name="block_type" id="qlb_type">
          <input type="hidden" name="block_title" id="qlb_title">
          <input type="hidden" name="col_width" value="4">
          <input type="hidden" name="sort_order" value="99">
          <input type="hidden" name="add_layout_block" value="1">
        </form>

        <!-- МОДАЛЬНОЕ ОКНО РЕДАКТИРОВАНИЯ БЛОКА СТРАНИЦЫ -->
        <div class="modal fade" id="pageBlockModal" tabindex="-1">
          <div class="modal-dialog modal-lg">
            <form method="post" class="modal-content rounded-4">
              <div class="modal-header">
                <h5 class="modal-title fw-bold">Редактирование блока страницы</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
              </div>
              <div class="modal-body">
                <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                <input type="hidden" name="block_id" id="pbm_id">
                <div class="row g-2 align-items-center mb-3">
                  <div class="col-md-3">
                    <label class="form-check-label fw-bold"><input type="checkbox" name="is_active" id="pbm_active" class="form-check-input me-1"> Активен</label>
                  </div>
                  <div class="col-md-4">
                    <label class="small fw-bold me-1">Ширина (0–12):</label>
                    <select name="col_width" id="pbm_width" class="form-select form-select-sm d-inline-block" style="width:auto;">
                      <?php for ($cw = 0; $cw <= 12; $cw++): ?>
                        <option value="<?= $cw ?>"><?= $cw ?> / 12 <?= $cw === 0 ? '(Скрыт)' : '' ?></option>
                      <?php endfor; ?>
                    </select>
                  </div>
                  <div class="col-md-3">
                    <label class="small fw-bold me-1">Позиция:</label>
                    <select name="side_pos" id="pbm_side" class="form-select form-select-sm d-inline-block" style="width:auto;">
                      <option value="left">Слева (Left)</option>
                      <option value="right">Справа (Right)</option>
                    </select>
                  </div>
                  <div class="col-md-2 text-md-end">
                    Порядок: <input type="number" name="sort_order" id="pbm_sort" style="width:55px;">
                  </div>
                </div>
                <div class="row g-2 mb-3">
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇷🇺 RU</label><input name="title_ru" id="pbm_tru" class="form-control form-control-sm"></div>
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇬🇧 EN</label><input name="title_en" id="pbm_ten" class="form-control form-control-sm"></div>
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇬🇪 KA</label><input name="title_ka" id="pbm_tka" class="form-control form-control-sm"></div>
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇺🇦 UK</label><input name="title_uk" id="pbm_tuk" class="form-control form-control-sm"></div>
                </div>
                <div class="row g-2">
                  <div class="col-md-6"><label class="form-label small">Контент 🇷🇺 RU</label><textarea name="content_ru" id="pbm_cru" class="form-control form-control-sm" rows="3"></textarea></div>
                  <div class="col-md-6"><label class="form-label small">Контент 🇬🇧 EN</label><textarea name="content_en" id="pbm_cen" class="form-control form-control-sm" rows="3"></textarea></div>
                  <div class="col-md-6"><label class="form-label small">Контент 🇬🇪 KA</label><textarea name="content_ka" id="pbm_cka" class="form-control form-control-sm" rows="3"></textarea></div>
                  <div class="col-md-6"><label class="form-label small">Контент 🇺🇦 UK</label><textarea name="content_uk" id="pbm_cuk" class="form-control form-control-sm" rows="3"></textarea></div>
                </div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-light rounded-pill" data-bs-dismiss="modal">Отмена</button>
                <button type="submit" name="update_block" class="btn btn-danger rounded-pill px-4 fw-bold">Сохранить блок</button>
              </div>
            </form>
          </div>
        </div>

        <!-- МОДАЛЬНОЕ ОКНО РЕДАКТИРОВАНИЯ БЛОКА ШАПКИ ИЛИ ПОДВАЛА -->
        <div class="modal fade" id="layoutBlockModal" tabindex="-1">
          <div class="modal-dialog modal-lg">
            <form method="post" class="modal-content rounded-4">
              <div class="modal-header">
                <h5 class="modal-title fw-bold">Редактирование блока Шапки / Подвала</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
              </div>
              <div class="modal-body">
                <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                <input type="hidden" name="layout_block_id" id="lbm_id">
                <div class="row g-3 mb-3">
                  <div class="col-md-6">
                    <label class="form-label small fw-bold">Ширина блока в сетке (0–12 колонок)</label>
                    <select name="col_width" id="lbm_width" class="form-select form-select-sm">
                      <?php for ($cw = 0; $cw <= 12; $cw++): ?>
                        <option value="<?= $cw ?>"><?= $cw ?> / 12 колонок <?= $cw === 0 ? '(Скрыть блок)' : '(' . round($cw / 12 * 100) . '%)' ?></option>
                      <?php endfor; ?>
                    </select>
                  </div>
                  <div class="col-md-6 d-flex align-items-end">
                    <label class="form-check-label fw-bold"><input type="checkbox" name="is_active" id="lbm_active" class="form-check-input me-1"> Блок отображается</label>
                  </div>
                </div>
                <div class="row g-2 mb-3">
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇷🇺 RU</label><input name="title_ru" id="lbm_tru" class="form-control form-control-sm"></div>
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇬🇧 EN</label><input name="title_en" id="lbm_ten" class="form-control form-control-sm"></div>
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇬🇪 KA</label><input name="title_ka" id="lbm_tka" class="form-control form-control-sm"></div>
                  <div class="col-md-6"><label class="form-label small fw-bold">Заголовок 🇺🇦 UK</label><input name="title_uk" id="lbm_tuk" class="form-control form-control-sm"></div>
                </div>
                <div class="row g-2">
                  <div class="col-md-6"><label class="form-label small">Текст блока 🇷🇺 RU</label><textarea name="content_ru" id="lbm_cru" class="form-control form-control-sm" rows="2"></textarea></div>
                  <div class="col-md-6"><label class="form-label small">Текст блока 🇬🇧 EN</label><textarea name="content_en" id="lbm_cen" class="form-control form-control-sm" rows="2"></textarea></div>
                  <div class="col-md-6"><label class="form-label small">Текст блока 🇬🇪 KA</label><textarea name="content_ka" id="lbm_cka" class="form-control form-control-sm" rows="2"></textarea></div>
                  <div class="col-md-6"><label class="form-label small">Текст блока 🇺🇦 UK</label><textarea name="content_uk" id="lbm_cuk" class="form-control form-control-sm" rows="2"></textarea></div>
                </div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-light rounded-pill" data-bs-dismiss="modal">Отмена</button>
                <button type="submit" name="update_single_layout_block" class="btn btn-danger rounded-pill px-4 fw-bold">Сохранить блок</button>
              </div>
            </form>
          </div>
        </div>

        <script>
          function quickAddBlock(zone, type, title) {
            if (zone === 'page' || zone === 'page_left' || zone === 'page_main' || zone === 'page_right') {
              document.getElementById('qpb_type').value = type;
              document.getElementById('qpb_title').value = title;
              const isSideDrop = (zone === 'page_left' || zone === 'page_right' || type === 'category_menu' || type === 'product_sort');
              document.getElementById('qpb_col_width').value = (zone === 'page_main') ? '12' : (isSideDrop ? '3' : '12');
              document.getElementById('qpb_side_pos').value = (zone === 'page_right') ? 'right' : 'left';
              document.getElementById('quickPageBlockForm').submit();
            } else {
              document.getElementById('qlb_area').value = zone;
              document.getElementById('qlb_type').value = type;
              document.getElementById('qlb_title').value = title;
              document.getElementById('quickLayoutBlockForm').submit();
            }
          }

          function openPageBlockEditor(blk) {
            document.getElementById('pbm_id').value = blk.id;
            document.getElementById('pbm_width').value = (blk.col_width !== undefined && blk.col_width !== null) ? blk.col_width : 12;
            document.getElementById('pbm_side').value = (blk.side_pos === 'right') ? 'right' : 'left';
            document.getElementById('pbm_active').checked = Number(blk.is_active) === 1;
            document.getElementById('pbm_sort').value = blk.sort_order || 0;
            document.getElementById('pbm_tru').value = blk.title_ru || '';
            document.getElementById('pbm_ten').value = blk.title_en || '';
            document.getElementById('pbm_tka').value = blk.title_ka || '';
            document.getElementById('pbm_tuk').value = blk.title_uk || '';
            document.getElementById('pbm_cru').value = blk.content_ru || '';
            document.getElementById('pbm_cen').value = blk.content_en || '';
            document.getElementById('pbm_cka').value = blk.content_ka || '';
            document.getElementById('pbm_cuk').value = blk.content_uk || '';
            new bootstrap.Modal(document.getElementById('pageBlockModal')).show();
          }

          function openLayoutEditor(lb) {
            document.getElementById('lbm_id').value = lb.id;
            document.getElementById('lbm_width').value = lb.col_width || 4;
            document.getElementById('lbm_active').checked = Number(lb.is_active) === 1;
            document.getElementById('lbm_tru').value = lb.title_ru || '';
            document.getElementById('lbm_ten').value = lb.title_en || '';
            document.getElementById('lbm_tka').value = lb.title_ka || '';
            document.getElementById('lbm_tuk').value = lb.title_uk || '';
            document.getElementById('lbm_cru').value = lb.content_ru || '';
            document.getElementById('lbm_cen').value = lb.content_en || '';
            document.getElementById('lbm_cka').value = lb.content_ka || '';
            document.getElementById('lbm_cuk').value = lb.content_uk || '';
            new bootstrap.Modal(document.getElementById('layoutBlockModal')).show();
          }

          // HTML5 Drag & Drop для перетаскивания существующих блоков и добавления новых из палитры
          let draggedEl = null;
          let palettePayload = null;

          document.querySelectorAll('.vb-palette-item').forEach(item => {
            item.addEventListener('dragstart', e => {
              draggedEl = null;
              palettePayload = {
                zone: item.dataset.newZone,
                type: item.dataset.newType,
                title: item.dataset.newTitle
              };
            });
          });

          document.querySelectorAll('.vb-draggable').forEach(el => {
            el.addEventListener('dragstart', e => {
              palettePayload = null;
              draggedEl = el;
              el.classList.add('dragging');
            });
            el.addEventListener('dragend', () => {
              el.classList.remove('dragging');
              document.querySelectorAll('.drag-over').forEach(x => x.classList.remove('drag-over'));
            });
            el.addEventListener('dragover', e => {
              e.preventDefault();
              if (draggedEl && draggedEl !== el && draggedEl.parentElement === el.parentElement) {
                el.classList.add('drag-over');
              }
            });
            el.addEventListener('dragleave', () => el.classList.remove('drag-over'));
            el.addEventListener('drop', e => {
              e.preventDefault();
              e.stopPropagation();
              el.classList.remove('drag-over');
              if (draggedEl && draggedEl !== el) {
                const srcParent = draggedEl.parentElement;
                const dstParent = el.parentElement;
                const srcZone = srcParent.dataset.zone || '';
                const dstZone = dstParent.dataset.zone || '';
                const pageZones = ['page', 'page_left', 'page_main', 'page_right'];
                if (srcParent === dstParent || (pageZones.includes(srcZone) && pageZones.includes(dstZone))) {
                  const children = Array.from(dstParent.children);
                  if (srcParent === dstParent && children.indexOf(draggedEl) < children.indexOf(el)) {
                    dstParent.insertBefore(draggedEl, el.nextSibling);
                  } else {
                    dstParent.insertBefore(draggedEl, el);
                  }
                  persistZoneOrder(dstParent);
                }
              }
            });
          });

          document.querySelectorAll('.vb-dropzone').forEach(zoneEl => {
            zoneEl.addEventListener('dragover', e => e.preventDefault());
            zoneEl.addEventListener('drop', e => {
              e.preventDefault();
              const targetZone = zoneEl.dataset.zone;
              const pageZones = ['page', 'page_left', 'page_main', 'page_right'];
              if (palettePayload) {
                if (palettePayload.zone === 'page' && pageZones.includes(targetZone)) {
                  quickAddBlock(targetZone, palettePayload.type, palettePayload.title);
                } else if (palettePayload.zone === 'layout' && (targetZone === 'header' || targetZone === 'footer')) {
                  quickAddBlock(targetZone, palettePayload.type, palettePayload.title);
                }
                palettePayload = null;
              } else if (draggedEl && pageZones.includes(targetZone)) {
                const srcParent = draggedEl.parentElement;
                if (srcParent !== zoneEl) {
                  zoneEl.appendChild(draggedEl);
                  persistZoneOrder(zoneEl);
                }
              }
            });
          });

          function persistZoneOrder(zoneEl) {
            const zone = zoneEl.dataset.zone;
            const ids = Array.from(zoneEl.querySelectorAll('.vb-draggable')).map(el => el.dataset.id).join(',');
            const fd = new FormData();
            fd.append('csrf', '<?= $_SESSION['csrf_token'] ?>');
            fd.append('save_visual_order', '1');
            fd.append('ajax', '1');
            fd.append('zone', zone);
            fd.append('ordered_ids', ids);
            fetch('admin.php', { method: 'POST', body: fd }).then(() => {
              const badge = document.getElementById('vb-save-status');
              if (badge) {
                badge.classList.remove('d-none');
                setTimeout(() => badge.classList.add('d-none'), 2200);
              }
              reloadPagePreviewFrames();
            });
          }

          function buildPreviewUrl(langCode) {
            const base = document.getElementById('vbInlinePreviewFrame').dataset.baseUrl;
            const sep = base.includes('?') ? '&' : '?';
            return base + sep + 'lang=' + encodeURIComponent(langCode || 'ru') + '&_preview_ts=' + Date.now();
          }

          function reloadPagePreviewFrames() {
            const inlineBox = document.getElementById('vb-inline-preview-box');
            const inlineFrame = document.getElementById('vbInlinePreviewFrame');
            const modalEl = document.getElementById('pagePreviewModal');
            const modalFrame = document.getElementById('vbModalPreviewFrame');
            const inlineLang = document.getElementById('vbInlineLangSelect') ? document.getElementById('vbInlineLangSelect').value : 'ru';
            const modalLang = document.getElementById('vbModalLangSelect') ? document.getElementById('vbModalLangSelect').value : inlineLang;

            if (inlineBox && !inlineBox.classList.contains('d-none') && inlineFrame) {
              inlineFrame.src = buildPreviewUrl(inlineLang);
            }
            if (modalEl && modalEl.classList.contains('show') && modalFrame) {
              modalFrame.src = buildPreviewUrl(modalLang);
            }
          }

          function toggleInlinePagePreview(forceState) {
            const box = document.getElementById('vb-inline-preview-box');
            const btn = document.getElementById('vbTogglePreviewBtn');
            const frame = document.getElementById('vbInlinePreviewFrame');
            if (!box || !btn || !frame) return;

            const shouldShow = (typeof forceState === 'boolean') ? forceState : box.classList.contains('d-none');
            if (shouldShow) {
              box.classList.remove('d-none');
              btn.classList.remove('btn-primary');
              btn.classList.add('btn-success');
              btn.innerHTML = '<i class="bi bi-eye-slash-fill"></i> <span>Скрыть превью</span>';
              const langVal = document.getElementById('vbInlineLangSelect')?.value || 'ru';
              frame.src = buildPreviewUrl(langVal);
              box.scrollIntoView({ behavior: 'smooth', block: 'start' });
            } else {
              box.classList.add('d-none');
              btn.classList.remove('btn-success');
              btn.classList.add('btn-primary');
              btn.innerHTML = '<i class="bi bi-display"></i> <span>Показать превью</span>';
            }
          }

          function openFullPreviewModal() {
            const modalEl = document.getElementById('pagePreviewModal');
            const modalFrame = document.getElementById('vbModalPreviewFrame');
            const inlineLang = document.getElementById('vbInlineLangSelect')?.value || 'ru';
            const modalLangSel = document.getElementById('vbModalLangSelect');
            if (modalLangSel) modalLangSel.value = inlineLang;
            if (modalFrame) modalFrame.src = buildPreviewUrl(inlineLang);
            new bootstrap.Modal(modalEl).show();
          }

          function setPreviewViewport(btnEl, widthVal, target) {
            const group = btnEl.parentElement;
            if (group) {
              group.querySelectorAll('button').forEach(b => b.classList.remove('active'));
            }
            btnEl.classList.add('active');
            const frameId = (target === 'modal') ? 'vbModalPreviewFrame' : 'vbInlinePreviewFrame';
            const frame = document.getElementById(frameId);
            if (frame) {
              frame.style.width = widthVal;
            }
          }
        </script>

        <!-- МОДАЛЬНОЕ ОКНО ПОЛНОЭКРАННОГО ПРЕВЬЮ РЕДАКТИРУЕМОЙ СТРАНИЦЫ -->
        <div class="modal fade" id="pagePreviewModal" tabindex="-1" aria-hidden="true">
          <div class="modal-dialog modal-fullscreen">
            <div class="modal-content">
              <div class="modal-header bg-dark text-white py-2">
                <div class="d-flex align-items-center gap-2">
                  <span class="badge bg-danger">ПРЕВЬЮ СТРАНИЦЫ</span>
                  <span class="fw-bold small"><?= htmlspecialchars(tField($selectedPage, 'title', $CURRENT_LANG, $pdo)) ?> (/<?= htmlspecialchars($selectedPage['slug'] ?? 'home') ?>)</span>
                </div>
                <div class="d-flex flex-wrap align-items-center gap-2 ms-auto me-3">
                  <div class="btn-group btn-group-sm" role="group">
                    <button type="button" class="btn btn-outline-light active" onclick="setPreviewViewport(this, '100%', 'modal')"><i class="bi bi-laptop"></i> Десктоп (100%)</button>
                    <button type="button" class="btn btn-outline-light" onclick="setPreviewViewport(this, '768px', 'modal')"><i class="bi bi-tablet"></i> Планшет (768px)</button>
                    <button type="button" class="btn btn-outline-light" onclick="setPreviewViewport(this, '390px', 'modal')"><i class="bi bi-phone"></i> Смартфон (390px)</button>
                  </div>
                  <select id="vbModalLangSelect" class="form-select form-select-sm bg-secondary text-white border-0" style="width:auto;" onchange="reloadPagePreviewFrames()">
                    <option value="ru">🇷🇺 RU</option>
                    <option value="en">🇬🇧 EN</option>
                    <option value="ka">🇬🇪 KA</option>
                    <option value="uk">🇺🇦 UK</option>
                  </select>
                  <button type="button" class="btn btn-sm btn-outline-light" onclick="reloadPagePreviewFrames()">
                    <i class="bi bi-arrow-clockwise"></i> Обновить
                  </button>
                </div>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
              </div>
              <div class="modal-body p-2 bg-secondary-subtle d-flex justify-content-center">
                <iframe id="vbModalPreviewFrame" src="about:blank" style="width:100%; height:100%; border:1px solid #cbd5e1; border-radius:10px; background:#fff; transition:width .25s ease;"></iframe>
              </div>
            </div>
          </div>
        </div>

      <?php elseif ($tab === 'header_footer'):
        $socialList = json_decode($settings['social_links_json'] ?? '[]', true) ?: [];
        $iconChoices = [
            'bi-instagram' => 'Instagram',
            'bi-facebook' => 'Facebook',
            'bi-telegram' => 'Telegram',
            'bi-youtube' => 'YouTube',
            'bi-tiktok' => 'TikTok',
            'bi-whatsapp' => 'WhatsApp',
            'bi-twitter-x' => 'X (Twitter)',
            'bi-linkedin' => 'LinkedIn',
            'bi-pinterest' => 'Pinterest',
            'bi-discord' => 'Discord',
            'bi-globe' => 'Website / Link'
        ];
      ?>
        <!-- КОНСТРУКТОР ШАПКИ И ПОДВАЛА САЙТА + ЛОГОТИПЫ + ЯРЛЫКИ СОЦИАЛЬНЫХ СЕТЕЙ -->
        <form method="post" enctype="multipart/form-data">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">

          <div class="row g-4">
            <!-- БЛОК 1: ШАПКА САЙТА (HEADER) И ЛОГОТИП -->
            <div class="col-lg-6">
              <div class="card border-0 shadow-sm rounded-4 h-100">
                <div class="card-body p-4">
                  <h5 class="fw-bold mb-3"><i class="bi bi-window-dock text-danger"></i> Конструктор Шапки сайта (Header)</h5>

                  <div class="p-3 bg-light rounded-4 mb-3 border">
                    <label class="form-label small fw-bold"><i class="bi bi-image"></i> Логотип в шапке сайта</label>
                    <?php if (!empty($settings['header_logo_url'])): ?>
                      <div class="mb-2 p-2 bg-white rounded border text-center">
                        <img src="<?= htmlspecialchars($settings['header_logo_url']) ?>" style="max-height:60px;" alt="Header Logo">
                      </div>
                    <?php endif; ?>
                    <div class="mb-2">
                      <input type="text" name="header_logo_url" id="headerLogoInput" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['header_logo_url'] ?? '') ?>" placeholder="URL логотипа или путь uploads/logo.png (пусто = текстовый логотип)">
                    </div>
                    <div class="row g-2 align-items-center">
                      <div class="col-8">
                        <label class="small text-muted">Загрузить новый файл логотипа:</label>
                        <input type="file" name="header_logo_file" class="form-control form-control-sm" accept="image/*">
                      </div>
                      <div class="col-4">
                        <label class="small text-muted">Высота (px):</label>
                        <input type="number" name="header_logo_height" class="form-control form-control-sm" value="<?= (int)($settings['header_logo_height'] ?? 42) ?>" min="24" max="110">
                      </div>
                    </div>
                  </div>

                  <div class="d-flex flex-wrap gap-3 mb-3">
                    <div class="form-check form-switch">
                      <input class="form-check-input" type="checkbox" name="header_topbar_enabled" id="hTopbar" <?= ($settings['header_topbar_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label small fw-semibold" for="hTopbar">Показывать верхнюю полосу (Topbar)</label>
                    </div>
                    <div class="form-check form-switch">
                      <input class="form-check-input" type="checkbox" name="header_show_socials" id="hSoc" <?= ($settings['header_show_socials'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label small fw-semibold" for="hSoc">Показывать ярлыки соцсетей в шапке</label>
                    </div>
                  </div>

                  <div class="row g-2 mb-3">
                    <div class="col-md-4">
                      <label class="form-label small fw-semibold">Ширина шапки сайта</label>
                      <select name="header_width" class="form-select form-select-sm">
                        <?php foreach ([
                          'inherit' => 'Как ширина листа сайта',
                          '1140px'  => 'Компактная (1140px)',
                          '1320px'  => 'Стандарт (1320px)',
                          '1560px'  => 'Широкая (1560px)',
                          '1760px'  => 'Сверхширокая (1760px)',
                          '100%'    => 'Максимум ширины страницы (100%)'
                        ] as $hwVal => $hwLbl): ?>
                          <option value="<?= $hwVal ?>" <?= ($settings['header_width'] ?? 'inherit') === $hwVal ? 'selected' : '' ?>><?= $hwLbl ?></option>
                        <?php endforeach; ?>
                      </select>
                    </div>
                    <div class="col-md-4">
                      <label class="form-label small fw-semibold">Высота шапки (px)</label>
                      <input type="number" name="header_height_px" class="form-control form-control-sm" min="64" max="320" value="<?= (int)($settings['header_height_px'] ?? 132) ?>">
                    </div>
                    <div class="col-md-4">
                      <label class="form-label small fw-semibold">Телефон в шапке</label>
                      <input type="text" name="header_phone" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['header_phone'] ?? '') ?>" placeholder="+995 32 2 00 00 00">
                    </div>
                  </div>
                  <div class="form-check form-switch mb-3">
                    <input class="form-check-input" type="checkbox" name="grid_auto_balance" id="gAutoBal" <?= ($settings['grid_auto_balance'] ?? '1') === '1' ? 'checked' : '' ?>>
                    <label class="form-check-label small fw-bold text-primary" for="gAutoBal">Автоматическая адаптация и симметричное выравнивание блоков (0–12) по ширине шапки, листа и подвала</label>
                  </div>
                  <div class="row g-2 align-items-center p-2 bg-primary-subtle bg-opacity-25 rounded-3 mb-3 border border-primary-subtle">
                    <div class="col-md-6">
                      <label class="form-label small fw-bold mb-1">Количество горизонтальных блоков в 1 строке шапки:</label>
                      <select name="header_cols_count" class="form-select form-select-sm">
                        <option value="0" <?= (int)($settings['header_cols_count'] ?? 0) === 0 ? 'selected' : '' ?>>Все активные блоки в 1 строку (авто)</option>
                        <?php for ($hc = 1; $hc <= 8; $hc++): ?>
                          <option value="<?= $hc ?>" <?= (int)($settings['header_cols_count'] ?? 0) === $hc ? 'selected' : '' ?>>Ровно <?= $hc ?> <?= $hc === 1 ? 'блок' : ($hc <= 4 ? 'блока' : 'блоков') ?> в строку</option>
                        <?php endfor; ?>
                      </select>
                    </div>
                    <div class="col-md-6 pt-md-3">
                      <div class="form-check form-switch">
                        <input class="form-check-input" type="checkbox" name="header_auto_vertical" id="hAutoVert" <?= ($settings['header_auto_vertical'] ?? '1') === '1' ? 'checked' : '' ?>>
                        <label class="form-check-label small fw-semibold" for="hAutoVert">Авто-установка вертикальных размеров блоков для симметрии шапки</label>
                      </div>
                    </div>
                  </div>

                  <!-- НАСТРАИВАЕМЫЙ БЛОК КНОПОК ПЕРЕКЛЮЧЕНИЯ ЯЗЫКА ИНТЕРФЕЙСА С ВЫБОРОМ ЯЗЫКОВ -->
                  <?php
                    $selLangs = array_filter(array_map('trim', explode(',', $settings['header_lang_codes'] ?? 'ru,en,ka,uk')));
                    if (empty($selLangs)) $selLangs = ['ru', 'en', 'ka', 'uk'];
                  ?>
                  <div class="p-3 bg-light rounded-4 mb-3 border">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                      <label class="form-label small fw-bold mb-0"><i class="bi bi-translate text-danger"></i> Блок переключения языков в шапке (<code>lang_theme</code>)</label>
                      <span class="badge bg-primary-subtle text-primary">Настраиваемый блок сетки</span>
                    </div>
                    <div class="small text-muted mb-2">Выберите языки, которые будут отображаться покупателям в шапке сайта:</div>
                    <div class="d-flex flex-wrap gap-3 mb-3">
                      <?php foreach (['ru' => '🇷🇺 RU (Русский)', 'en' => '🇬🇧 EN (English)', 'ka' => '🇬🇪 KA (ქართული)', 'uk' => '🇺🇦 UK (Українська)'] as $lCode => $lTitle): ?>
                        <div class="form-check">
                          <input class="form-check-input" type="checkbox" name="header_lang_codes[]" value="<?= $lCode ?>" id="hl_<?= $lCode ?>" <?= in_array($lCode, $selLangs, true) ? 'checked' : '' ?>>
                          <label class="form-check-label small fw-semibold" for="hl_<?= $lCode ?>"><?= $lTitle ?></label>
                        </div>
                      <?php endforeach; ?>
                    </div>
                    <div class="row g-2 align-items-center">
                      <div class="col-md-4">
                        <label class="small text-muted">Вид переключателя:</label>
                        <select name="header_lang_style" class="form-select form-select-sm">
                          <option value="buttons" <?= ($settings['header_lang_style'] ?? 'buttons') === 'buttons' ? 'selected' : '' ?>>Прямоугольные кнопки (RU | EN)</option>
                          <option value="pills" <?= ($settings['header_lang_style'] ?? 'buttons') === 'pills' ? 'selected' : '' ?>>Закруглённые кнопки (Pills)</option>
                          <option value="dropdown" <?= ($settings['header_lang_style'] ?? 'buttons') === 'dropdown' ? 'selected' : '' ?>>Выпадающий список выбора языка</option>
                        </select>
                      </div>
                      <div class="col-md-3">
                        <label class="small text-muted">Размер кнопок:</label>
                        <select name="header_lang_btn_size" class="form-select form-select-sm">
                          <option value="xs" <?= ($settings['header_lang_btn_size'] ?? 'sm') === 'xs' ? 'selected' : '' ?>>Мини (XS)</option>
                          <option value="sm" <?= ($settings['header_lang_btn_size'] ?? 'sm') === 'sm' ? 'selected' : '' ?>>Компактный (SM)</option>
                          <option value="md" <?= ($settings['header_lang_btn_size'] ?? 'sm') === 'md' ? 'selected' : '' ?>>Стандарт (MD)</option>
                          <option value="lg" <?= ($settings['header_lang_btn_size'] ?? 'sm') === 'lg' ? 'selected' : '' ?>>Крупный (LG)</option>
                          <option value="xl" <?= ($settings['header_lang_btn_size'] ?? 'sm') === 'xl' ? 'selected' : '' ?>>Очень крупный (XL)</option>
                        </select>
                      </div>
                      <div class="col-md-3">
                        <label class="small text-muted">Выравнивание:</label>
                        <select name="header_lang_align" class="form-select form-select-sm">
                          <option value="end" <?= ($settings['header_lang_align'] ?? 'end') === 'end' ? 'selected' : '' ?>>Справа</option>
                          <option value="center" <?= ($settings['header_lang_align'] ?? 'end') === 'center' ? 'selected' : '' ?>>По центру</option>
                          <option value="start" <?= ($settings['header_lang_align'] ?? 'end') === 'start' ? 'selected' : '' ?>>Слева</option>
                        </select>
                      </div>
                      <div class="col-md-2 pt-3">
                        <div class="form-check form-switch">
                          <input class="form-check-input" type="checkbox" name="header_lang_show_flag" id="hlFlag" <?= ($settings['header_lang_show_flag'] ?? '1') === '1' ? 'checked' : '' ?>>
                          <label class="form-check-label small" for="hlFlag">Флаги</label>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div class="p-3 bg-light rounded-4 mb-3 border">
                    <label class="form-label small fw-bold"><i class="bi bi-list-ul text-danger"></i> Пункты меню шапки (выберите страницы по именам)</label>
                    <?php $activeMenuIds = array_filter(array_map('intval', explode(',', $settings['header_menu_page_ids'] ?? ''))); ?>
                    <div class="d-flex flex-wrap gap-3">
                      <?php foreach ($pages as $pgItem): ?>
                        <label class="form-check-label small bg-white px-2 py-1 rounded border">
                          <input type="checkbox" class="form-check-input me-1" name="menu_page_ids[]" value="<?= $pgItem['id'] ?>" <?= (empty($activeMenuIds) || in_array((int)$pgItem['id'], $activeMenuIds, true)) ? 'checked' : '' ?>>
                          <?= htmlspecialchars(tField($pgItem, 'title', $CURRENT_LANG, $pdo)) ?>
                        </label>
                      <?php endforeach; ?>
                    </div>
                  </div>

                  <label class="form-label small fw-bold">Текст верхней панели шапки на 4 языках</label>
                  <div class="row g-2">
                    <div class="col-6"><input name="header_topbar_ru" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['header_topbar_ru'] ?? '') ?>" placeholder="🇷🇺 RU"></div>
                    <div class="col-6"><input name="header_topbar_en" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['header_topbar_en'] ?? '') ?>" placeholder="🇬🇧 EN"></div>
                    <div class="col-6"><input name="header_topbar_ka" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['header_topbar_ka'] ?? '') ?>" placeholder="🇬🇪 KA"></div>
                    <div class="col-6"><input name="header_topbar_uk" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['header_topbar_uk'] ?? '') ?>" placeholder="🇺🇦 UK"></div>
                  </div>
                </div>
              </div>
            </div>

            <!-- БЛОК 2: ПОДВАЛ САЙТА (FOOTER) И ЛОГОТИП ПОДВАЛА -->
            <div class="col-lg-6">
              <div class="card border-0 shadow-sm rounded-4 h-100">
                <div class="card-body p-4">
                  <h5 class="fw-bold mb-3"><i class="bi bi-layout-text-window-reverse text-danger"></i> Конструктор Подвала сайта (Footer)</h5>
                  <div class="mb-3">
                    <label class="form-label small fw-semibold">Ширина подвала сайта (вплоть до максимума ширины страницы)</label>
                    <select name="footer_width" class="form-select form-select-sm">
                      <?php foreach ([
                        'inherit' => 'Как ширина листа сайта',
                        '1140px'  => 'Компактная (1140px)',
                        '1320px'  => 'Стандарт (1320px)',
                        '1560px'  => 'Широкая (1560px)',
                        '1760px'  => 'Сверхширокая (1760px)',
                        '100%'    => 'Максимум ширины страницы (100%)'
                      ] as $fwVal => $fwLbl): ?>
                        <option value="<?= $fwVal ?>" <?= ($settings['footer_width'] ?? 'inherit') === $fwVal ? 'selected' : '' ?>><?= $fwLbl ?></option>
                      <?php endforeach; ?>
                    </select>
                  </div>

                  <div class="p-3 bg-light rounded-4 mb-3 border">
                    <label class="form-label small fw-bold"><i class="bi bi-image"></i> Логотип в подвале сайта</label>
                    <?php if (!empty($settings['footer_logo_url'])): ?>
                      <div class="mb-2 p-2 bg-dark rounded text-center">
                        <img src="<?= htmlspecialchars($settings['footer_logo_url']) ?>" style="max-height:60px;" alt="Footer Logo">
                      </div>
                    <?php endif; ?>
                    <div class="mb-2">
                      <input type="text" name="footer_logo_url" id="footerLogoInput" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_logo_url'] ?? '') ?>" placeholder="URL логотипа подвала (пусто = берётся из шапки)">
                    </div>
                    <div class="row g-2 align-items-center">
                      <div class="col-8">
                        <label class="small text-muted">Загрузить новый файл логотипа подвала:</label>
                        <input type="file" name="footer_logo_file" class="form-control form-control-sm" accept="image/*">
                      </div>
                      <div class="col-4">
                        <label class="small text-muted">Высота (px):</label>
                        <input type="number" name="footer_logo_height" class="form-control form-control-sm" value="<?= (int)($settings['footer_logo_height'] ?? 44) ?>" min="24" max="120">
                      </div>
                    </div>
                  </div>

                  <div class="d-flex flex-wrap gap-3 mb-3">
                    <div class="form-check form-switch">
                      <input class="form-check-input" type="checkbox" name="footer_show_socials" id="fSoc" <?= ($settings['footer_show_socials'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label small fw-semibold" for="fSoc">Показывать кнопки соцсетей в подвале</label>
                    </div>
                    <div class="form-check form-switch">
                      <input class="form-check-input" type="checkbox" name="footer_show_payments" id="fPay" <?= ($settings['footer_show_payments'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label small fw-semibold" for="fPay">Показывать значки оплаты (TBC / BOG / Visa)</label>
                    </div>
                  </div>

                  <label class="form-label small fw-bold">Описание компании в подвале (4 языка)</label>
                  <div class="row g-2 mb-2">
                    <div class="col-6"><textarea name="footer_about_ru" class="form-control form-control-sm" rows="2" placeholder="🇷🇺 RU"><?= htmlspecialchars($settings['footer_about_ru'] ?? '') ?></textarea></div>
                    <div class="col-6"><textarea name="footer_about_en" class="form-control form-control-sm" rows="2" placeholder="🇬🇧 EN"><?= htmlspecialchars($settings['footer_about_en'] ?? '') ?></textarea></div>
                    <div class="col-6"><textarea name="footer_about_ka" class="form-control form-control-sm" rows="2" placeholder="🇬🇪 KA"><?= htmlspecialchars($settings['footer_about_ka'] ?? '') ?></textarea></div>
                    <div class="col-6"><textarea name="footer_about_uk" class="form-control form-control-sm" rows="2" placeholder="🇺🇦 UK"><?= htmlspecialchars($settings['footer_about_uk'] ?? '') ?></textarea></div>
                  </div>

                  <label class="form-label small fw-bold">Адрес и контакты в подвале (4 языка)</label>
                  <div class="row g-2 mb-2">
                    <div class="col-6"><input name="footer_contacts_ru" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_contacts_ru'] ?? '') ?>" placeholder="🇷🇺 RU"></div>
                    <div class="col-6"><input name="footer_contacts_en" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_contacts_en'] ?? '') ?>" placeholder="🇬🇧 EN"></div>
                    <div class="col-6"><input name="footer_contacts_ka" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_contacts_ka'] ?? '') ?>" placeholder="🇬🇪 KA"></div>
                    <div class="col-6"><input name="footer_contacts_uk" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_contacts_uk'] ?? '') ?>" placeholder="🇺🇦 UK"></div>
                  </div>

                  <label class="form-label small fw-bold">Копирайт внизу подвала (4 языка)</label>
                  <div class="row g-2">
                    <div class="col-6"><input name="footer_copyright_ru" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_copyright_ru'] ?? '') ?>" placeholder="🇷🇺 RU"></div>
                    <div class="col-6"><input name="footer_copyright_en" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_copyright_en'] ?? '') ?>" placeholder="🇬🇧 EN"></div>
                    <div class="col-6"><input name="footer_copyright_ka" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_copyright_ka'] ?? '') ?>" placeholder="🇬🇪 KA"></div>
                    <div class="col-6"><input name="footer_copyright_uk" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['footer_copyright_uk'] ?? '') ?>" placeholder="🇺🇦 UK"></div>
                  </div>
                </div>
              </div>
            </div>

            <!-- БЛОК 3: КОНСТРУКТОР ЯРЛЫКОВ СОЦИАЛЬНЫХ СЕТЕЙ -->
            <div class="col-12">
              <div class="card border-0 shadow-sm rounded-4">
                <div class="card-body p-4">
                  <div class="d-flex justify-content-between align-items-center mb-3">
                    <h5 class="fw-bold mb-0"><i class="bi bi-share-fill text-danger"></i> Ярлыки социальных сетей (отображаются в шапке и подвале)</h5>
                    <button type="button" class="btn btn-sm btn-outline-dark rounded-pill" onclick="addSocialRow()"><i class="bi bi-plus-lg"></i> Добавить соцсеть</button>
                  </div>
                  <div id="social-rows-container" class="d-flex flex-column gap-2">
                    <?php foreach ($socialList as $soc): ?>
                      <div class="row g-2 align-items-center social-row border rounded-3 p-2 bg-light">
                        <div class="col-md-3">
                          <input type="text" name="soc_name[]" class="form-control form-control-sm" value="<?= htmlspecialchars($soc['name']) ?>" placeholder="Название (напр. Instagram)">
                        </div>
                        <div class="col-md-3">
                          <select name="soc_icon[]" class="form-select form-select-sm">
                            <?php foreach ($iconChoices as $icVal => $icLbl): ?>
                              <option value="<?= $icVal ?>" <?= ($soc['icon'] ?? '') === $icVal ? 'selected' : '' ?>><?= $icLbl ?> (<?= $icVal ?>)</option>
                            <?php endforeach; ?>
                          </select>
                        </div>
                        <div class="col-md-4">
                          <input type="url" name="soc_url[]" class="form-control form-control-sm" value="<?= htmlspecialchars($soc['url']) ?>" placeholder="https://...">
                        </div>
                        <div class="col-md-1">
                          <input type="color" name="soc_color[]" class="form-control form-control-color form-control-sm w-100" value="<?= htmlspecialchars($soc['color'] ?? '#ff4747') ?>">
                        </div>
                        <div class="col-md-1 text-end">
                          <button type="button" class="btn btn-sm btn-outline-danger" onclick="this.closest('.social-row').remove()"><i class="bi bi-trash"></i></button>
                        </div>
                      </div>
                    <?php endforeach; ?>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div class="mt-4 mb-5">
            <button type="submit" name="save_header_footer" class="btn btn-danger btn-lg rounded-pill px-5 fw-bold">
              <i class="bi bi-check2-circle"></i> Сохранить Шапку, Подвал, Меню, Логотипы и Соцсети
            </button>
          </div>
        </form>

        <!-- БЛОЧНЫЙ КОНСТРУКТОР ШАПКИ И ПОДВАЛА С ИЗМЕНЕНИЕМ РАЗМЕРОВ БЛОКОВ (1–12 КОЛОНОК) -->
        <?php
          $allLayoutBlocks = $pdo->query("SELECT * FROM layout_blocks ORDER BY area ASC, sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
        ?>
        <div class="row g-4">
          <div class="col-lg-4">
            <div class="card border-0 shadow-sm rounded-4">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-plus-square-fill text-danger"></i> Добавить блок в Шапку / Подвал</h5>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="mb-2">
                    <label class="form-label small fw-semibold">Область размещения</label>
                    <select name="area" class="form-select form-select-sm">
                      <option value="header">Шапка сайта (Header)</option>
                      <option value="footer">Подвал сайта (Footer)</option>
                    </select>
                  </div>
                  <div class="mb-2">
                    <label class="form-label small fw-semibold">Тип блока</label>
                    <select name="block_type" class="form-select form-select-sm">
                      <option value="logo">Логотип (Logo)</option>
                      <option value="search_bar">Строка поиска (Search Bar)</option>
                      <option value="nav_menu">Меню страниц (Navigation Menu)</option>
                      <option value="user_cart">Корзина и вход/регистрация (Cart & Auth)</option>
                      <option value="socials">Ярлыки социальных сетей (Socials)</option>
                      <option value="contacts_pay">Контакты и способы оплаты (Contacts & Pay)</option>
                      <option value="lang_theme">Кнопки переключения языка интерфейса (Language Switcher)</option>
                      <option value="custom_text">Произвольный текстовый блок (Custom Text)</option>
                    </select>
                  </div>
                  <div class="mb-2">
                    <label class="form-label small fw-semibold">Ширина блока (от 0 до 12 колонок сетки)</label>
                    <select name="col_width" class="form-select form-select-sm">
                      <?php for ($cw = 0; $cw <= 12; $cw++): ?>
                        <option value="<?= $cw ?>" <?= $cw === 4 ? 'selected' : '' ?>><?= $cw ?> / 12 колонок (<?= round($cw / 12 * 100) ?>%)</option>
                      <?php endfor; ?>
                    </select>
                  </div>
                  <div class="mb-2">
                    <label class="form-label small fw-semibold">Заголовок блока</label>
                    <input name="block_title" class="form-control form-control-sm" placeholder="Например: Поддержка 24/7">
                  </div>
                  <div class="mb-2">
                    <label class="form-label small fw-semibold">Текст блока (для текстового блока)</label>
                    <textarea name="block_content" class="form-control form-control-sm" rows="2"></textarea>
                  </div>
                  <div class="mb-3">
                    <label class="form-label small fw-semibold">Порядок сортировки</label>
                    <input type="number" name="sort_order" class="form-control form-control-sm" value="10">
                  </div>
                  <button type="submit" name="add_layout_block" class="btn btn-dark btn-sm w-100 rounded-pill fw-bold">Добавить блок в макет</button>
                </form>
              </div>
            </div>
          </div>

          <div class="col-lg-8">
            <div class="card border-0 shadow-sm rounded-4">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-columns-gap text-danger"></i> Блоки Шапки и Подвала (изменение размеров и порядка)</h5>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="table-responsive">
                    <table class="table align-middle small">
                      <thead><tr><th>Область</th><th>Тип</th><th>Заголовок</th><th>Ширина (0–12)</th><th>Порядок</th><th>Активен</th><th></th></tr></thead>
                      <tbody>
                        <?php foreach ($allLayoutBlocks as $lb): ?>
                          <tr>
                            <td><span class="badge <?= $lb['area'] === 'header' ? 'bg-primary' : 'bg-secondary' ?>"><?= strtoupper($lb['area']) ?></span></td>
                            <td><code><?= htmlspecialchars($lb['block_type']) ?></code></td>
                            <td>
                              <input type="hidden" name="lb_id[]" value="<?= $lb['id'] ?>">
                              <input name="lb_title_ru[]" class="form-control form-control-sm" value="<?= htmlspecialchars($lb['title_ru']) ?>">
                            </td>
                            <td>
                              <select name="lb_col_width[]" class="form-select form-select-sm">
                                <?php for ($cw = 0; $cw <= 12; $cw++): ?>
                                  <option value="<?= $cw ?>" <?= (int)$lb['col_width'] === $cw ? 'selected' : '' ?>><?= $cw ?>/12</option>
                                <?php endfor; ?>
                              </select>
                            </td>
                            <td style="width:75px;"><input type="number" name="lb_sort[]" class="form-control form-control-sm" value="<?= (int)$lb['sort_order'] ?>"></td>
                            <td><input type="checkbox" name="lb_active[<?= $lb['id'] ?>]" <?= $lb['is_active'] ? 'checked' : '' ?>></td>
                            <td>
                              <button type="submit" name="delete_layout_block" value="1" onclick="this.form.layout_block_id.value=<?= $lb['id'] ?>" class="btn btn-sm btn-outline-danger"><i class="bi bi-trash"></i></button>
                            </td>
                          </tr>
                        <?php endforeach; ?>
                      </tbody>
                    </table>
                  </div>
                  <input type="hidden" name="layout_block_id" value="0">
                  <button type="submit" name="save_layout_blocks" class="btn btn-danger rounded-pill px-4 fw-bold">Сохранить размеры и порядок блоков</button>
                </form>
              </div>
            </div>
          </div>
        </div>

        <script>
          function addSocialRow() {
            const container = document.getElementById('social-rows-container');
            const div = document.createElement('div');
            div.className = 'row g-2 align-items-center social-row border rounded-3 p-2 bg-light';
            div.innerHTML = `
              <div class="col-md-3"><input type="text" name="soc_name[]" class="form-control form-control-sm" placeholder="Название соцсети"></div>
              <div class="col-md-3">
                <select name="soc_icon[]" class="form-select form-select-sm">
                  <option value="bi-instagram">Instagram</option>
                  <option value="bi-facebook">Facebook</option>
                  <option value="bi-telegram">Telegram</option>
                  <option value="bi-youtube">YouTube</option>
                  <option value="bi-tiktok">TikTok</option>
                  <option value="bi-whatsapp">WhatsApp</option>
                  <option value="bi-twitter-x">X (Twitter)</option>
                  <option value="bi-linkedin">LinkedIn</option>
                  <option value="bi-globe">Website / Link</option>
                </select>
              </div>
              <div class="col-md-4"><input type="url" name="soc_url[]" class="form-control form-control-sm" placeholder="https://..."></div>
              <div class="col-md-1"><input type="color" name="soc_color[]" class="form-control form-control-color form-control-sm w-100" value="#ff4747"></div>
              <div class="col-md-1 text-end"><button type="button" class="btn btn-sm btn-outline-danger" onclick="this.closest('.social-row').remove()"><i class="bi bi-trash"></i></button></div>
            `;
            container.appendChild(div);
          }
        </script>

      <?php elseif ($tab === 'design'):
        $curThemeKey = $settings['color_theme'] ?? 'ali-red';
        $cp = [
            'custom_primary'   => $settings['custom_primary'] ?? '#ff4747',
            'custom_secondary' => $settings['custom_secondary'] ?? '#ff6a00',
            'custom_accent'    => $settings['custom_accent'] ?? '#ffd000',
            'custom_bg'        => $settings['custom_bg'] ?? '#f4f4f4',
            'custom_surface'   => $settings['custom_surface'] ?? '#ffffff',
            'custom_topbar'    => $settings['custom_topbar'] ?? '#191919',
            'custom_text'      => $settings['custom_text'] ?? '#191919',
        ];
      ?>
        <form method="post">
          <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">

          <div class="row g-4">
            <!-- ЛЕВАЯ КОЛОНКА: ГОТОВЫЕ ЦВЕТОВЫЕ ТЕМЫ + СЕТКА -->
            <div class="col-lg-6">
              <div class="card border-0 shadow-sm rounded-4 h-100">
                <div class="card-body p-4">
                  <h4 class="fw-bold mb-1"><i class="bi bi-palette-fill text-danger"></i> Готовые цветовые темы</h4>
                  <p class="text-muted small mb-3">Выберите готовую палитру или активируйте «Свою ручную палитру»</p>

                  <div class="row g-2 mb-4">
                    <?php foreach ($themes as $tKey => $tData): ?>
                      <div class="col-12">
                        <label class="border rounded-3 p-2 d-flex align-items-center justify-content-between <?= $curThemeKey === $tKey ? 'border-danger bg-danger-subtle' : 'bg-white' ?>" style="cursor:pointer;">
                          <div class="d-flex align-items-center gap-2">
                            <input type="radio" name="color_theme" value="<?= htmlspecialchars($tKey) ?>" <?= $curThemeKey === $tKey ? 'checked' : '' ?> onchange="if(this.value!=='custom'){loadPresetToCustom(this.dataset)}"
                              data-primary="<?= htmlspecialchars($tData['primary']) ?>"
                              data-secondary="<?= htmlspecialchars($tData['secondary']) ?>"
                              data-accent="<?= htmlspecialchars($tData['accent']) ?>"
                              data-bg="<?= htmlspecialchars($tData['bg']) ?>"
                              data-surface="<?= htmlspecialchars($tData['surface']) ?>"
                              data-topbar="<?= htmlspecialchars($tData['topbar']) ?>"
                              data-text="<?= htmlspecialchars($tData['text']) ?>">
                            <span class="fw-semibold small"><?= htmlspecialchars($tData['name']) ?></span>
                          </div>
                          <div class="d-flex gap-1">
                            <span style="width:18px;height:18px;border-radius:50%;background:<?= $tData['primary'] ?>;border:1px solid rgba(0,0,0,.15);" title="Primary"></span>
                            <span style="width:18px;height:18px;border-radius:50%;background:<?= $tData['secondary'] ?>;border:1px solid rgba(0,0,0,.15);" title="Secondary"></span>
                            <span style="width:18px;height:18px;border-radius:50%;background:<?= $tData['accent'] ?>;border:1px solid rgba(0,0,0,.15);" title="Accent"></span>
                            <span style="width:18px;height:18px;border-radius:50%;background:<?= $tData['topbar'] ?>;border:1px solid rgba(0,0,0,.15);" title="Topbar/Footer"></span>
                            <span style="width:18px;height:18px;border-radius:50%;background:<?= $tData['bg'] ?>;border:1px solid rgba(0,0,0,.15);" title="Background"></span>
                          </div>
                        </label>
                      </div>
                    <?php endforeach; ?>
                  </div>

                  <h6 class="fw-bold border-top pt-3 mb-3">Параметры витрины и сетки</h6>
                  <div class="row g-3">
                    <div class="col-md-12">
                      <label class="form-label small fw-bold">Название магазина (Site Name)</label>
                      <input type="text" name="site_name" class="form-control" value="<?= htmlspecialchars($settings['site_name'] ?? 'AliCMS') ?>">
                    </div>
                    <div class="col-md-6">
                      <label class="form-label small fw-bold">Карточек товаров в строке (0–7)</label>
                      <select name="grid_cols" class="form-select">
                        <?php for ($g = 0; $g <= 7; $g++): ?>
                          <option value="<?= $g ?>" <?= (int)($settings['grid_cols'] ?? 4) === $g ? 'selected' : '' ?>>
                            <?= $g === 0 ? '0 — Скрыть сетку товаров' : "$g в ряд" ?>
                          </option>
                        <?php endfor; ?>
                      </select>
                    </div>
                    <div class="col-md-6">
                      <label class="form-label small fw-bold">Ширина контента</label>
                      <select name="container_width" class="form-select">
                        <?php foreach (['1140px' => 'Компактная (1140px)', '1320px' => 'Стандарт (1320px)', '1560px' => 'Широкая (1560px)', '100%' => 'На весь экран (100%)'] as $wVal => $wLabel): ?>
                          <option value="<?= $wVal ?>" <?= ($settings['container_width'] ?? '1320px') === $wVal ? 'selected' : '' ?>><?= $wLabel ?></option>
                        <?php endforeach; ?>
                      </select>
                    </div>
                    <div class="col-md-12">
                      <label class="form-label small fw-bold">Форма блока строки поиска</label>
                      <select name="search_bar_shape" class="form-select">
                        <option value="rect" <?= ($settings['search_bar_shape'] ?? 'rect') === 'rect' ? 'selected' : '' ?>>▭ Прямоугольная форма (строгий стиль маркетплейса)</option>
                        <option value="pill" <?= ($settings['search_bar_shape'] ?? 'rect') === 'pill' ? 'selected' : '' ?>>💊 Закруглённая форма (капсула / pill)</option>
                      </select>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <!-- ПРАВАЯ КОЛОНКА: РУЧНАЯ НАСТРОЙКА ЦВЕТОВОЙ ТЕМЫ + ЖИВОЕ ПРЕВЬЮ -->
            <div class="col-lg-6">
              <div class="card border-0 shadow-sm rounded-4 h-100">
                <div class="card-body p-4">
                  <div class="d-flex justify-content-between align-items-center mb-2">
                    <h4 class="fw-bold mb-0"><i class="bi bi-sliders2 text-danger"></i> Ручная настройка цветов</h4>
                    <button type="button" class="btn btn-sm btn-outline-danger rounded-pill" onclick="activateCustomRadio()">Использовать свою палитру</button>
                  </div>
                  <p class="text-muted small mb-3">Настройте каждый цвет вручную через палитру или HEX-код — при изменении цвета автоматически выбирается режим «Своя ручная палитра».</p>

                  <?php
                    $colorControls = [
                      ['custom_primary',   'Основной цвет бренда (Кнопки, цены, активные элементы)', $cp['custom_primary']],
                      ['custom_secondary', 'Вторичный цвет градиента (Баннеры, акценты)', $cp['custom_secondary']],
                      ['custom_accent',    'Акцентный цвет (Скидки, рейтинг, бейджи)', $cp['custom_accent']],
                      ['custom_topbar',    'Цвет верхней панели и подвала (Topbar & Footer)', $cp['custom_topbar']],
                      ['custom_bg',        'Фон всей страницы (Background)', $cp['custom_bg']],
                      ['custom_surface',   'Фон карточек товаров и шапки (Surface)', $cp['custom_surface']],
                      ['custom_text',      'Основной цвет текста (Text)', $cp['custom_text']],
                    ];
                  ?>

                  <div class="d-flex flex-column gap-2 mb-4">
                    <?php foreach ($colorControls as [$fieldKey, $fieldLabel, $fieldVal]): ?>
                      <div class="border rounded-3 p-2 bg-light d-flex align-items-center justify-content-between gap-2">
                        <div class="small fw-semibold"><?= $fieldLabel ?></div>
                        <div class="d-flex align-items-center gap-2 flex-shrink-0">
                          <input type="color" id="picker_<?= $fieldKey ?>" value="<?= htmlspecialchars($fieldVal) ?>"
                                 class="form-control form-control-color p-1" style="width:42px;height:34px;"
                                 oninput="syncColorInput('<?= $fieldKey ?>', this.value)">
                          <input type="text" name="<?= $fieldKey ?>" id="hex_<?= $fieldKey ?>" value="<?= htmlspecialchars($fieldVal) ?>"
                                 maxlength="7" class="form-control form-control-sm font-monospace text-uppercase" style="width:92px;"
                                 oninput="syncPickerInput('<?= $fieldKey ?>', this.value)">
                        </div>
                      </div>
                    <?php endforeach; ?>
                  </div>

                  <!-- ЖИВОЕ ПРЕВЬЮ РУЧНОЙ ПАЛИТРЫ -->
                  <div class="fw-bold small mb-2">Предпросмотр выбранных цветов в реальном времени:</div>
                  <div id="themeLivePreview" class="rounded-4 overflow-hidden border shadow-sm" style="background:<?= $cp['custom_bg'] ?>;color:<?= $cp['custom_text'] ?>;">
                    <div id="prevTopbar" class="px-3 py-2 text-white d-flex justify-content-between align-items-center" style="background:<?= $cp['custom_topbar'] ?>;font-size:12px;">
                      <span class="fw-bold">Topbar & Footer</span>
                      <span id="prevAccent" class="badge text-dark" style="background:<?= $cp['custom_accent'] ?>;">★ 4.9 АКЦИЯ</span>
                    </div>
                    <div id="prevHero" class="p-3 text-white" style="background:linear-gradient(135deg, <?= $cp['custom_primary'] ?> 0%, <?= $cp['custom_secondary'] ?> 100%);">
                      <div class="fw-bold">Промо-баннер маркетплейса</div>
                      <div class="small opacity-75">Градиент из основного и вторичного цветов</div>
                    </div>
                    <div class="p-3">
                      <div id="prevCard" class="p-3 rounded-3 border d-flex justify-content-between align-items-center" style="background:<?= $cp['custom_surface'] ?>;">
                        <div>
                          <div class="fw-bold small">Пример карточки товара</div>
                          <div id="prevPrice" class="fw-bold" style="color:<?= $cp['custom_primary'] ?>;">149.00 $</div>
                        </div>
                        <button type="button" id="prevBtn" class="btn btn-sm text-white rounded-pill px-3 fw-bold" style="background:<?= $cp['custom_primary'] ?>;">В корзину</button>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <div class="mt-4 text-end">
            <button type="submit" name="save_design" class="btn btn-danger btn-lg rounded-pill px-5 fw-bold shadow-sm">
              <i class="bi bi-check2-circle"></i> Сохранить дизайн и цвета
            </button>
          </div>
        </form>

        <script>
          function activateCustomRadio() {
            const customRadio = document.querySelector('input[name="color_theme"][value="custom"]');
            if (customRadio) customRadio.checked = true;
          }

          function syncColorInput(key, val) {
            const hexEl = document.getElementById('hex_' + key);
            if (hexEl) hexEl.value = val.toUpperCase();
            activateCustomRadio();
            updateLiveThemePreview();
          }

          function syncPickerInput(key, val) {
            if (/^#[0-9a-fA-F]{6}$/.test(val)) {
              const pickerEl = document.getElementById('picker_' + key);
              if (pickerEl) pickerEl.value = val;
              activateCustomRadio();
              updateLiveThemePreview();
            }
          }

          function loadPresetToCustom(ds) {
            const keys = ['primary', 'secondary', 'accent', 'bg', 'surface', 'topbar', 'text'];
            keys.forEach(k => {
              const fullKey = 'custom_' + k;
              const v = ds[k];
              if (v) {
                const p = document.getElementById('picker_' + fullKey);
                const h = document.getElementById('hex_' + fullKey);
                if (p) p.value = v;
                if (h) h.value = v.toUpperCase();
              }
            });
            updateLiveThemePreview();
          }

          function updateLiveThemePreview() {
            const getC = k => document.getElementById('picker_custom_' + k)?.value || '#000000';
            const primary = getC('primary');
            const secondary = getC('secondary');
            const accent = getC('accent');
            const bg = getC('bg');
            const surface = getC('surface');
            const topbar = getC('topbar');
            const text = getC('text');

            const box = document.getElementById('themeLivePreview');
            box.style.background = bg;
            box.style.color = text;
            document.getElementById('prevTopbar').style.background = topbar;
            document.getElementById('prevAccent').style.background = accent;
            document.getElementById('prevHero').style.background = `linear-gradient(135deg, ${primary} 0%, ${secondary} 100%)`;
            document.getElementById('prevCard').style.background = surface;
            document.getElementById('prevPrice').style.color = primary;
            document.getElementById('prevBtn').style.background = primary;
          }
        </script>

      <?php elseif ($tab === 'catalog'): ?>
        <!-- ВКЛАДКА 3: РЕДАКТИРОВАНИЕ 24 КАТЕГОРИЙ (И ИЗОБРАЖЕНИЙ ДЛЯ СЛАЙДЕРА) + ДОБАВЛЕНИЕ ТОВАРОВ -->
        <div class="row g-4">
          <div class="col-lg-5">
            <div class="card border-0 shadow-sm rounded-4 mb-4">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-plus-circle-fill text-danger"></i> Добавить товар</h5>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="mb-2">
                    <label class="form-label small">Категория</label>
                    <select name="category_id" class="form-select form-select-sm">
                      <?php foreach ($categories as $cat): ?>
                        <option value="<?= $cat['id'] ?>"><?= htmlspecialchars(tField($cat, 'title', $CURRENT_LANG, $pdo)) ?></option>
                      <?php endforeach; ?>
                    </select>
                  </div>
                  <div class="mb-2"><label class="form-label small">Название (на любом языке)</label><input name="title" class="form-control form-control-sm" required></div>
                  <div class="row g-2 mb-2">
                    <div class="col-4"><label class="form-label small">Цена (₾ GEL)</label><input type="number" step="0.01" name="price" class="form-control form-control-sm" required></div>
                    <div class="col-4"><label class="form-label small">Старая (₾ GEL)</label><input type="number" step="0.01" name="old_price" class="form-control form-control-sm"></div>
                    <div class="col-4"><label class="form-label small fw-bold text-success">Остаток (шт.)</label><input type="number" name="stock_qty" value="25" min="0" class="form-control form-control-sm" required></div>
                  </div>
                  <div class="mb-3"><label class="form-label small">URL фото (или путь из Медиафайлов uploads/...)</label><input name="image_url" class="form-control form-control-sm" placeholder="uploads/..."></div>
                  <button type="submit" name="add_product" class="btn btn-danger btn-sm w-100 rounded-pill fw-bold">Опубликовать товар</button>
                </form>
              </div>
            </div>

            <!-- НАСТРОЙКА РЕГИОНАЛЬНЫХ ВАЛЮТ И КУРСОВ (БАЗОВАЯ ВАЛЮТА: ГРУЗИНСКИЙ ЛАРИ GEL ₾) -->
            <?php $adminCurrencies = alicmsGetCurrencies($settings); ?>
            <div class="card border-0 shadow-sm rounded-4 mt-3">
              <div class="card-body p-4">
                <h6 class="fw-bold mb-2"><i class="bi bi-currency-exchange text-danger"></i> Валюты по регионам (базовая: ₾ GEL)</h6>
                <p class="small text-muted mb-2">Все цены товаров задаются в грузинских лари (<strong>GEL ₾</strong>) и автоматически пересчитываются в карточках при выборе региона покупателем.</p>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="mb-2">
                    <label class="form-label small fw-semibold">Валюта витрины по умолчанию:</label>
                    <select name="default_currency" class="form-select form-select-sm">
                      <?php foreach ($adminCurrencies as $acCode => $acMeta): ?>
                        <option value="<?= htmlspecialchars($acCode) ?>" <?= ($settings['default_currency'] ?? 'GEL') === $acCode ? 'selected' : '' ?>>
                          <?= htmlspecialchars($acMeta['region']) ?> — <?= htmlspecialchars($acMeta['symbol']) ?> <?= htmlspecialchars($acCode) ?> (<?= htmlspecialchars($acMeta['name']) ?>)
                        </option>
                      <?php endforeach; ?>
                    </select>
                  </div>
                  <div class="table-responsive mb-2">
                    <table class="table table-sm align-middle small mb-0">
                      <thead class="table-light">
                        <tr><th>Код</th><th>Регион</th><th>Курс за 1 ₾ (GEL)</th></tr>
                      </thead>
                      <tbody>
                        <?php foreach ($adminCurrencies as $acCode => $acMeta): ?>
                          <tr>
                            <td class="fw-bold"><?= htmlspecialchars($acMeta['symbol']) ?> <?= htmlspecialchars($acCode) ?></td>
                            <td><input type="text" name="curr_region[<?= htmlspecialchars($acCode) ?>]" value="<?= htmlspecialchars($acMeta['region']) ?>" class="form-control form-control-sm"></td>
                            <td style="width:110px;">
                              <input type="number" step="0.0001" min="0.0001" name="curr_rate[<?= htmlspecialchars($acCode) ?>]"
                                     value="<?= htmlspecialchars((string)$acMeta['rate']) ?>"
                                     class="form-control form-control-sm" <?= $acCode === 'GEL' ? 'readonly' : '' ?>>
                            </td>
                          </tr>
                        <?php endforeach; ?>
                      </tbody>
                    </table>
                  </div>
                  <button type="submit" name="save_regional_currencies" class="btn btn-outline-danger btn-sm w-100 rounded-pill fw-bold">Сохранить курсы валют</button>
                </form>
              </div>
            </div>
          </div>

          <div class="col-lg-7">
            <div class="card border-0 shadow-sm rounded-4">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-images text-danger"></i> Изображения и переводы 24 категорий (для слайдера)</h5>
                <div style="max-height: 620px; overflow-y: auto;">
                  <?php foreach ($categories as $cat): ?>
                    <form method="post" class="border rounded-3 p-3 mb-2">
                      <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                      <input type="hidden" name="category_id" value="<?= $cat['id'] ?>">
                      <div class="d-flex align-items-center gap-2 mb-2">
                        <img src="<?= htmlspecialchars($cat['image_url']) ?>" style="width:42px;height:42px;object-fit:cover;" class="rounded">
                        <input name="image_url" class="form-control form-control-sm" value="<?= htmlspecialchars($cat['image_url']) ?>" placeholder="URL изображения">
                      </div>
                      <div class="row g-1 mb-2">
                        <div class="col-6"><input name="title_ru" class="form-control form-control-sm" value="<?= htmlspecialchars($cat['title_ru']) ?>" placeholder="RU"></div>
                        <div class="col-6"><input name="title_en" class="form-control form-control-sm" value="<?= htmlspecialchars($cat['title_en']) ?>" placeholder="EN"></div>
                        <div class="col-6"><input name="title_ka" class="form-control form-control-sm" value="<?= htmlspecialchars($cat['title_ka']) ?>" placeholder="KA"></div>
                        <div class="col-6"><input name="title_uk" class="form-control form-control-sm" value="<?= htmlspecialchars($cat['title_uk']) ?>" placeholder="UK"></div>
                      </div>
                      <button type="submit" name="update_category" class="btn btn-dark btn-sm rounded-pill px-3">Сохранить категорию</button>
                    </form>
                  <?php endforeach; ?>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- СВОДКА СКЛАДА И УПРАВЛЕНИЕ ОСТАТКАМИ / ПРОДАЖАМИ ТОВАРОВ -->
        <?php
          $invStats = $pdo->query("SELECT COUNT(*) AS sku_cnt, COALESCE(SUM(stock_qty),0) AS total_stock, COALESCE(SUM(sold_count),0) AS total_sold, COALESCE(SUM(sold_count * price),0) AS est_revenue FROM products")->fetch(PDO::FETCH_ASSOC);
          $invProducts = $pdo->query("SELECT p.*, c.title_ru AS cat_name FROM products p LEFT JOIN categories c ON c.id = p.category_id ORDER BY p.stock_qty ASC, p.sold_count DESC LIMIT 60")->fetchAll(PDO::FETCH_ASSOC);
        ?>
        <div class="card border-0 shadow-sm rounded-4 mt-4">
          <div class="card-body p-4">
            <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
              <h5 class="fw-bold mb-0"><i class="bi bi-boxes text-danger"></i> Складской учёт: остатки в наличии и проданные товары</h5>
              <div class="d-flex flex-wrap gap-2 small">
                <span class="badge bg-dark px-3 py-2">Позиций (SKU): <?= (int)$invStats['sku_cnt'] ?></span>
                <span class="badge bg-success px-3 py-2">Всего в наличии: <?= (int)$invStats['total_stock'] ?> шт.</span>
                <span class="badge bg-primary px-3 py-2">Всего продано: <?= (int)$invStats['total_sold'] ?> шт.</span>
                <span class="badge bg-danger px-3 py-2">Оборот по продажам: <?= number_format((float)$invStats['est_revenue'], 2, '.', ' ') ?> ₾ (GEL)</span>
              </div>
            </div>
            <div class="table-responsive" style="max-height:460px;">
              <table class="table table-sm align-middle small">
                <thead class="table-light">
                  <tr><th>ID</th><th>Товар</th><th>Категория</th><th>Цена (₾ GEL)</th><th>В наличии (шт.)</th><th>Продано (шт.)</th><th>Выручка</th><th></th></tr>
                </thead>
                <tbody>
                  <?php foreach ($invProducts as $ip): ?>
                    <tr>
                      <form method="post">
                        <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                        <input type="hidden" name="product_id" value="<?= $ip['id'] ?>">
                        <td class="fw-bold">#<?= $ip['id'] ?></td>
                        <td class="text-truncate" style="max-width:240px;"><?= htmlspecialchars($ip['title']) ?></td>
                        <td class="text-muted"><?= htmlspecialchars($ip['cat_name'] ?? '') ?></td>
                        <td style="width:105px;"><input type="number" step="0.01" name="price" value="<?= htmlspecialchars($ip['price']) ?>" class="form-control form-control-sm"></td>
                        <td style="width:105px;">
                          <input type="number" name="stock_qty" min="0" value="<?= (int)$ip['stock_qty'] ?>" class="form-control form-control-sm <?= (int)$ip['stock_qty'] <= 3 ? 'border-danger text-danger fw-bold' : '' ?>">
                        </td>
                        <td style="width:105px;"><input type="number" name="sold_count" min="0" value="<?= (int)$ip['sold_count'] ?>" class="form-control form-control-sm"></td>
                        <td class="fw-bold text-success"><?= number_format((float)$ip['price'] * (int)$ip['sold_count'], 2, '.', ' ') ?> ₾</td>
                        <td><button type="submit" name="update_product_stock" class="btn btn-dark btn-sm rounded-pill px-3">Обновить</button></td>
                      </form>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>

      <?php elseif ($tab === 'media'): ?>
        <!-- ВКЛАДКА 4: ЗАГРУЗЧИК НОВЫХ ФАЙЛОВ НА СЕРВЕР -->
        <div class="card border-0 shadow-sm rounded-4">
          <div class="card-body p-4">
            <h5 class="fw-bold mb-3"><i class="bi bi-cloud-arrow-up-fill text-danger"></i> Загрузка новых файлов и изображений на сервер</h5>
            <form method="post" enctype="multipart/form-data" class="row g-2 align-items-center mb-4">
              <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
              <div class="col-md-8">
                <input type="file" name="media_file" class="form-control" required>
              </div>
              <div class="col-md-4">
                <button type="submit" name="upload_media" class="btn btn-danger w-100 rounded-pill fw-bold"><i class="bi bi-upload"></i> <?= t('Загрузить файл') ?></button>
              </div>
            </form>

            <div class="row g-3">
              <?php foreach ($mediaFiles as $mf): ?>
                <div class="col-6 col-md-3">
                  <div class="border rounded-4 p-2 text-center h-100">
                    <?php if (in_array($mf['file_type'], ['jpg','jpeg','png','webp','gif','svg'], true)): ?>
                      <img src="<?= htmlspecialchars($mf['file_path']) ?>" class="rounded mb-2" style="width:100%;height:120px;object-fit:cover;">
                    <?php else: ?>
                      <div class="py-4 bg-light rounded mb-2"><i class="bi bi-file-earmark-zip fs-1"></i></div>
                    <?php endif; ?>
                    <div class="small fw-semibold text-truncate"><?= htmlspecialchars($mf['file_name']) ?></div>
                    <input type="text" class="form-control form-control-sm mt-1 text-center" value="<?= htmlspecialchars($mf['file_path']) ?>" readonly onclick="this.select();document.execCommand('copy');">
                  </div>
                </div>
              <?php endforeach; ?>
            </div>
          </div>
        </div>

      <?php elseif ($tab === 'payments'): ?>
        <!-- ВКЛАДКА 5: НАСТРОЙКИ ОПЛАТЫ (ОНЛАЙН, ПРЯМОЙ ПЕРЕВОД IBAN, TBC BANK, BANK OF GEORGIA, ПРИ ПОЛУЧЕНИИ) -->
        <div class="card border-0 shadow-sm rounded-4">
          <div class="card-body p-4">
            <h5 class="fw-bold mb-4"><i class="bi bi-credit-card-2-back-fill text-danger"></i> Настройки приёма платежей</h5>
            <form method="post">
              <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
              <div class="row g-4">
                <div class="col-md-6">
                  <div class="border rounded-4 p-3 h-100">
                    <div class="form-check form-switch mb-2">
                      <input class="form-check-input" type="checkbox" name="pay_tbc_enabled" id="pTbc" <?= ($settings['pay_tbc_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label fw-bold text-info" for="pTbc">Картой TBC Bank (TBC E-Commerce)</label>
                    </div>
                    <div class="mb-2"><label class="form-label small">TBC Client ID / Merchant ID</label><input name="pay_tbc_client_id" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['pay_tbc_client_id'] ?? '') ?>"></div>
                    <div><label class="form-label small">TBC IBAN счёт</label><input name="pay_tbc_iban" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['pay_tbc_iban'] ?? '') ?>"></div>
                  </div>
                </div>

                <div class="col-md-6">
                  <div class="border rounded-4 p-3 h-100">
                    <div class="form-check form-switch mb-2">
                      <input class="form-check-input" type="checkbox" name="pay_bog_enabled" id="pBog" <?= ($settings['pay_bog_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label fw-bold text-warning" for="pBog">Картой Bank of Georgia (BOG iPay)</label>
                    </div>
                    <div class="mb-2"><label class="form-label small">BOG Client ID</label><input name="pay_bog_client_id" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['pay_bog_client_id'] ?? '') ?>"></div>
                    <div><label class="form-label small">Bank of Georgia IBAN счёт</label><input name="pay_bog_iban" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['pay_bog_iban'] ?? '') ?>"></div>
                  </div>
                </div>

                <div class="col-md-6">
                  <div class="border rounded-4 p-3 h-100">
                    <div class="form-check form-switch mb-2">
                      <input class="form-check-input" type="checkbox" name="pay_online_enabled" id="pOnl" <?= ($settings['pay_online_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label fw-bold text-primary" for="pOnl">Оплата онлайн банковской картой (Visa / Mastercard)</label>
                    </div>
                    <div><label class="form-label small">Merchant ID онлайн-шлюза</label><input name="pay_online_merchant" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['pay_online_merchant'] ?? '') ?>"></div>
                  </div>
                </div>

                <div class="col-md-6">
                  <div class="border rounded-4 p-3 h-100">
                    <div class="form-check form-switch mb-2">
                      <input class="form-check-input" type="checkbox" name="pay_transfer_enabled" id="pTr" <?= ($settings['pay_transfer_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label fw-bold text-success" for="pTr">Прямой банковский перевод (IBAN)</label>
                    </div>
                    <div><label class="form-label small">Реквизиты для прямого перевода</label><textarea name="pay_transfer_details" class="form-control form-control-sm" rows="2"><?= htmlspecialchars($settings['pay_transfer_details'] ?? '') ?></textarea></div>
                  </div>
                </div>

                <div class="col-12">
                  <div class="border rounded-4 p-3">
                    <div class="form-check form-switch mb-2">
                      <input class="form-check-input" type="checkbox" name="pay_cod_enabled" id="pCod" <?= ($settings['pay_cod_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                      <label class="form-check-label fw-bold text-danger" for="pCod">Оплата по факту доставки товара (наличными / картой курьеру)</label>
                    </div>
                    <div><label class="form-label small">Комментарий для покупателя при доставке</label><input name="pay_cod_note" class="form-control form-control-sm" value="<?= htmlspecialchars($settings['pay_cod_note'] ?? '') ?>"></div>
                  </div>
                </div>
              </div>
              <button type="submit" name="save_payments" class="btn btn-danger rounded-pill px-5 fw-bold mt-4"><?= t('Сохранить изменения') ?></button>
            </form>
          </div>
        </div>

      <?php elseif ($tab === 'orders'):
        $finStats = $pdo->query("
            SELECT
                COUNT(*) AS total_orders,
                COALESCE(SUM(total_amount), 0) AS total_turnover,
                COALESCE(SUM(CASE WHEN payment_status = 'paid' THEN paid_amount ELSE 0 END), 0) AS total_paid,
                COALESCE(SUM(CASE WHEN payment_status = 'pending' THEN total_amount ELSE 0 END), 0) AS total_pending
            FROM orders
        ")->fetch(PDO::FETCH_ASSOC);
        $totalUnitsSoldInOrders = 0;
        foreach ($orders as $oRow) {
            if (($oRow['payment_status'] ?? 'pending') !== 'refunded') {
                foreach ((json_decode($oRow['items_json'] ?: '[]', true) ?: []) as $it) {
                    $totalUnitsSoldInOrders += (int)($it['qty'] ?? 0);
                }
            }
        }
      ?>
        <!-- ВКЛАДКА 6: ЗАКАЗЫ, ПОДСЧЁТ ОПЛАТЫ И ПРОДАННЫХ ТОВАРОВ -->
        <div class="row g-3 mb-4">
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Всего заказов</div>
              <div class="fs-4 fw-bold"><?= (int)$finStats['total_orders'] ?></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Продано единиц по заказам</div>
              <div class="fs-4 fw-bold text-primary"><?= $totalUnitsSoldInOrders ?> шт.</div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Оплачено покупателями</div>
              <div class="fs-4 fw-bold text-success"><?= number_format((float)$finStats['total_paid'], 2, '.', ' ') ?> ₾</div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Ожидает оплаты (IBAN / COD)</div>
              <div class="fs-4 fw-bold text-warning"><?= number_format((float)$finStats['total_pending'], 2, '.', ' ') ?> ₾</div>
            </div>
          </div>
        </div>

        <div class="card border-0 shadow-sm rounded-4">
          <div class="card-body p-4">
            <h5 class="fw-bold mb-3"><i class="bi bi-receipt text-danger"></i> Поступившие заказы и финансовый контроль оплаты</h5>
            <div class="table-responsive">
              <table class="table align-middle small">
                <thead class="table-light">
                  <tr><th>#</th><th>Покупатель</th><th>Состав заказа</th><th>Метод оплаты</th><th>Сумма</th><th>Статус оплаты</th><th>Статус доставки</th><th>Дата</th><th></th></tr>
                </thead>
                <tbody>
                  <?php foreach ($orders as $ord):
                    $oItems = json_decode($ord['items_json'] ?: '[]', true) ?: [];
                    $pSt = $ord['payment_status'] ?? 'pending';
                  ?>
                    <tr>
                      <form method="post">
                        <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                        <input type="hidden" name="order_id" value="<?= $ord['id'] ?>">
                        <td class="fw-bold">#<?= $ord['id'] ?></td>
                        <td>
                          <div class="fw-bold"><?= htmlspecialchars($ord['customer_name']) ?></div>
                          <div class="text-muted"><?= htmlspecialchars($ord['customer_phone']) ?></div>
                        </td>
                        <td style="max-width:220px;">
                          <?php foreach ($oItems as $it): ?>
                            <div class="text-truncate">• <?= htmlspecialchars($it['title'] ?? '') ?> × <b><?= (int)($it['qty'] ?? 1) ?></b></div>
                          <?php endforeach; ?>
                        </td>
                        <td><span class="badge bg-dark"><?= htmlspecialchars($ord['payment_method']) ?></span></td>
                        <td class="fw-bold text-danger"><?= number_format((float)$ord['total_amount'], 2, '.', ' ') ?> ₾</td>
                        <td>
                          <select name="payment_status" class="form-select form-select-sm <?= $pSt === 'paid' ? 'border-success text-success fw-bold' : ($pSt === 'refunded' ? 'border-danger text-danger' : '') ?>">
                            <option value="pending" <?= $pSt === 'pending' ? 'selected' : '' ?>>Ожидает оплаты</option>
                            <option value="paid" <?= $pSt === 'paid' ? 'selected' : '' ?>>Оплачено (<?= number_format((float)$ord['total_amount'], 2, '.', ' ') ?> ₾)</option>
                            <option value="refunded" <?= $pSt === 'refunded' ? 'selected' : '' ?>>Возврат (вернуть на склад)</option>
                          </select>
                        </td>
                        <td>
                          <select name="status" class="form-select form-select-sm">
                            <option value="new" <?= $ord['status'] === 'new' ? 'selected' : '' ?>>Новый</option>
                            <option value="paid" <?= $ord['status'] === 'paid' ? 'selected' : '' ?>>Оплачен</option>
                            <option value="shipping" <?= $ord['status'] === 'shipping' ? 'selected' : '' ?>>В доставке</option>
                            <option value="completed" <?= $ord['status'] === 'completed' ? 'selected' : '' ?>>Завершён</option>
                          </select>
                        </td>
                        <td class="text-muted"><?= htmlspecialchars($ord['created_at']) ?></td>
                        <td><button type="submit" name="update_order_finance" class="btn btn-dark btn-sm rounded-pill px-3">Сохранить</button></td>
                      </form>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>

      <?php elseif ($tab === 'security'):
        $secLogs = $pdo->query("SELECT * FROM security_logs ORDER BY id DESC LIMIT 120")->fetchAll(PDO::FETCH_ASSOC);
        $blockedIps = $pdo->query("SELECT * FROM blocked_ips ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC);
        $blockedIpMap = array_column($blockedIps, 'reason', 'ip_address');
        $vpnCount = (int)$pdo->query("SELECT COUNT(*) FROM security_logs WHERE is_vpn = 1")->fetchColumn();
        $blockedCount = (int)$pdo->query("SELECT COUNT(*) FROM security_logs WHERE action_taken = 'blocked'")->fetchColumn();
        $integrityReport = alicmsScanCoreIntegrity(__DIR__);
      ?>
        <!-- ВКЛАДКА 7: БЕЗОПАСНОСТЬ ЯДРА CMS (МОНИТОРИНГ СОЕДИНЕНИЙ, VPN-ДЕТЕКТОР, БЛОКИРОВКА IP, WAF, ANTI-DDOS, ANTI-BACKDOOR) -->
        <div class="row g-3 mb-4">
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Статус защиты ядра CMS</div>
              <div class="fs-5 fw-bold <?= ($settings['sec_enabled'] ?? '1') === '1' ? 'text-success' : 'text-danger' ?>">
                <?= ($settings['sec_enabled'] ?? '1') === '1' ? '🛡️ Активна (WAF + Anti-DDoS)' : '⚠️ Отключена' ?>
              </div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Подключения через VPN / Proxy</div>
              <div class="fs-4 fw-bold text-warning"><?= $vpnCount ?></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Отражено атак / блокировок</div>
              <div class="fs-4 fw-bold text-danger"><?= $blockedCount ?></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white">
              <div class="text-muted small">Контроль целостности и бэкдоров</div>
              <div class="fs-5 fw-bold <?= $integrityReport['clean'] ? 'text-success' : 'text-danger' ?>">
                <?= $integrityReport['clean'] ? '✓ Бэкдоров не найдено' : '🚨 Угроз: ' . count($integrityReport['suspicious']) ?>
              </div>
            </div>
          </div>
        </div>

        <div class="row g-4 mb-4">
          <div class="col-lg-6">
            <div class="card border-0 shadow-sm rounded-4 h-100">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-shield-check text-danger"></i> Настройки защиты ядра, VPN и Anti-DDoS</h5>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="form-check form-switch mb-3">
                    <input class="form-check-input" type="checkbox" name="sec_enabled" id="secEn" <?= ($settings['sec_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                    <label class="form-check-label fw-bold" for="secEn">Включить защиту ядра CMS (мониторинг всех соединений)</label>
                  </div>
                  <div class="form-check form-switch mb-3">
                    <input class="form-check-input" type="checkbox" name="sec_block_vpn" id="secVpn" <?= ($settings['sec_block_vpn'] ?? '0') === '1' ? 'checked' : '' ?>>
                    <label class="form-check-label fw-bold text-warning" for="secVpn">Блокировать входящие подключения через VPN / Proxy / Tor</label>
                    <div class="text-muted small">При выключении VPN-соединения отслеживаются и помечаются в журнале без блокировки.</div>
                  </div>
                  <div class="form-check form-switch mb-3">
                    <input class="form-check-input" type="checkbox" name="sec_waf_enabled" id="secWaf" <?= ($settings['sec_waf_enabled'] ?? '1') === '1' ? 'checked' : '' ?>>
                    <label class="form-check-label fw-bold" for="secWaf">WAF-фильтр от SQL-инъекций, XSS, LFI и загрузки бэкдоров</label>
                  </div>
                  <div class="row g-2 mb-3">
                    <div class="col-md-6">
                      <label class="form-label small fw-bold">Лимит Anti-DDoS (запросов/мин с 1 IP)</label>
                      <input type="number" name="sec_ddos_rpm" min="20" max="1000" value="<?= (int)($settings['sec_ddos_rpm'] ?? 90) ?>" class="form-control form-control-sm">
                    </div>
                    <div class="col-md-6">
                      <label class="form-label small fw-bold">Порог авто-бана WAF (0–100 баллов)</label>
                      <input type="number" name="sec_auto_ban_score" min="0" max="100" value="<?= (int)($settings['sec_auto_ban_score'] ?? 80) ?>" class="form-control form-control-sm">
                    </div>
                  </div>
                  <button type="submit" name="save_security_settings" class="btn btn-danger rounded-pill px-4 fw-bold">Сохранить параметры защиты</button>
                </form>
              </div>
            </div>
          </div>

          <div class="col-lg-6">
            <div class="card border-0 shadow-sm rounded-4 h-100">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-ban text-danger"></i> Индивидуальная блокировка IP-адресов</h5>
                <form method="post" class="row g-2 mb-3">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="col-md-5"><input name="ip_address" class="form-control form-control-sm" placeholder="IPv4 или IPv6 (напр. 185.220.101.4)" required></div>
                  <div class="col-md-4"><input name="ban_reason" class="form-control form-control-sm" placeholder="Причина блокировки"></div>
                  <div class="col-md-3"><button type="submit" name="block_ip_action" class="btn btn-dark btn-sm w-100 rounded-pill fw-bold">Заблокировать</button></div>
                </form>

                <div style="max-height:220px;overflow-y:auto;">
                  <?php if (empty($blockedIps)): ?>
                    <div class="text-muted small">Список заблокированных IP-адресов пуст.</div>
                  <?php else: ?>
                    <table class="table table-sm align-middle small">
                      <thead><tr><th>IP-адрес</th><th>Причина</th><th>Срок</th><th></th></tr></thead>
                      <tbody>
                        <?php foreach ($blockedIps as $bip): ?>
                          <tr>
                            <td class="fw-bold font-monospace text-danger"><?= htmlspecialchars($bip['ip_address']) ?></td>
                            <td><?= htmlspecialchars($bip['reason']) ?></td>
                            <td class="text-muted"><?= $bip['expires_at'] ? htmlspecialchars($bip['expires_at']) : 'Постоянно' ?></td>
                            <td>
                              <form method="post">
                                <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                                <input type="hidden" name="ip_address" value="<?= htmlspecialchars($bip['ip_address']) ?>">
                                <button type="submit" name="unblock_ip_action" class="btn btn-outline-success btn-sm py-0 px-2 rounded-pill">Разблокировать</button>
                              </form>
                            </td>
                          </tr>
                        <?php endforeach; ?>
                      </tbody>
                    </table>
                  <?php endif; ?>
                </div>
              </div>
            </div>
          </div>
        </div>

        <?php
          $flashMaster = $_SESSION['flash_new_master_key'] ?? null;
          unset($_SESSION['flash_new_master_key']);
          if (empty($settings['admin_master_key_hash'])) {
              $autoMaster = alicmsEnsureMasterRecoveryKey($pdo, $settings);
              if ($autoMaster) $flashMaster = $autoMaster;
          }
        ?>
        <div class="row g-4 mb-4">
          <div class="col-lg-7">
            <div class="card border-0 shadow-sm rounded-4 h-100">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-3"><i class="bi bi-envelope-at-fill text-danger"></i> Почтовый шлюз (PHP mail / SMTP) для восстановления паролей</h5>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="row g-2 mb-3">
                    <div class="col-md-4">
                      <label class="form-label small fw-bold">Способ отправки</label>
                      <select name="mail_driver" class="form-select form-select-sm">
                        <option value="mail" <?= ($settings['mail_driver'] ?? 'mail') === 'mail' ? 'selected' : '' ?>>Встроенный PHP mail()</option>
                        <option value="smtp" <?= ($settings['mail_driver'] ?? '') === 'smtp' ? 'selected' : '' ?>>Внешний SMTP-сервер</option>
                      </select>
                    </div>
                    <div class="col-md-4">
                      <label class="form-label small fw-bold">Email отправителя</label>
                      <input type="email" name="mail_from_email" value="<?= htmlspecialchars($settings['mail_from_email'] ?? '') ?>" class="form-control form-control-sm" placeholder="noreply@domain.com">
                    </div>
                    <div class="col-md-4">
                      <label class="form-label small fw-bold">Имя отправителя</label>
                      <input type="text" name="mail_from_name" value="<?= htmlspecialchars($settings['mail_from_name'] ?? 'AliCMS') ?>" class="form-control form-control-sm">
                    </div>
                  </div>
                  <div class="row g-2 mb-3">
                    <div class="col-md-4">
                      <label class="form-label small fw-bold">SMTP Хост</label>
                      <input type="text" name="smtp_host" value="<?= htmlspecialchars($settings['smtp_host'] ?? '') ?>" class="form-control form-control-sm" placeholder="smtp.gmail.com">
                    </div>
                    <div class="col-md-2">
                      <label class="form-label small fw-bold">Порт</label>
                      <input type="number" name="smtp_port" value="<?= (int)($settings['smtp_port'] ?? 587) ?>" class="form-control form-control-sm">
                    </div>
                    <div class="col-md-2">
                      <label class="form-label small fw-bold">Шифрование</label>
                      <select name="smtp_encryption" class="form-select form-select-sm">
                        <option value="tls" <?= ($settings['smtp_encryption'] ?? 'tls') === 'tls' ? 'selected' : '' ?>>TLS</option>
                        <option value="ssl" <?= ($settings['smtp_encryption'] ?? '') === 'ssl' ? 'selected' : '' ?>>SSL</option>
                        <option value="none" <?= ($settings['smtp_encryption'] ?? '') === 'none' ? 'selected' : '' ?>>Нет</option>
                      </select>
                    </div>
                    <div class="col-md-2">
                      <label class="form-label small fw-bold">SMTP Логин</label>
                      <input type="text" name="smtp_user" value="<?= htmlspecialchars($settings['smtp_user'] ?? '') ?>" class="form-control form-control-sm">
                    </div>
                    <div class="col-md-2">
                      <label class="form-label small fw-bold">SMTP Пароль</label>
                      <input type="password" name="smtp_pass" class="form-control form-control-sm" placeholder="<?= !empty($settings['smtp_pass']) ? '••••••' : '' ?>">
                    </div>
                  </div>
                  <div class="d-flex flex-wrap gap-2 align-items-center">
                    <button type="submit" name="save_mail_settings" class="btn btn-dark btn-sm rounded-pill px-4 fw-bold">Сохранить настройки почты</button>
                  </div>
                </form>
                <hr class="my-3">
                <form method="post" class="row g-2 align-items-center">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="col-md-7">
                    <input type="email" name="test_email_to" value="<?= htmlspecialchars($_SESSION['admin_user']['email'] ?? '') ?>" class="form-control form-control-sm" placeholder="Email для тестовой отправки" required>
                  </div>
                  <div class="col-md-5">
                    <button type="submit" name="send_test_email" class="btn btn-outline-danger btn-sm w-100 rounded-pill fw-bold"><i class="bi bi-send"></i> Отправить тест</button>
                  </div>
                </form>
              </div>
            </div>
          </div>

          <div class="col-lg-5">
            <div class="card border-0 shadow-sm rounded-4 h-100">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-2"><i class="bi bi-key-fill text-warning"></i> Резервный мастер-ключ администратора</h5>
                <p class="text-muted small mb-3">Используется для аварийного сброса пароля администратора на странице входа <code>admin.php?master=1</code> без доступа к почте.</p>
                <div class="p-2 px-3 bg-light border rounded-3 font-monospace small mb-3">
                  Активный ключ: <strong><?= htmlspecialchars($settings['admin_master_key_hint'] ?? 'не задан') ?></strong>
                </div>
                <?php if ($flashMaster): ?>
                  <div class="alert alert-warning py-2 small mb-3">
                    <div class="fw-bold mb-1">Новый мастер-ключ (скопируйте сейчас!):</div>
                    <input type="text" class="form-control form-control-sm font-monospace fw-bold" value="<?= htmlspecialchars($flashMaster) ?>" readonly onclick="this.select()">
                  </div>
                <?php endif; ?>
                <form method="post" onsubmit="return confirm('Перегенерировать резервный мастер-ключ? Старый ключ перестанет действовать.');">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <button type="submit" name="regenerate_master_key" class="btn btn-outline-dark btn-sm rounded-pill px-4 fw-bold">
                    <i class="bi bi-arrow-repeat"></i> Перегенерировать мастер-ключ
                  </button>
                </form>
              </div>
            </div>
          </div>
        </div>

        <div class="card border-0 shadow-sm rounded-4 mb-4">
          <div class="card-body p-4">
            <h5 class="fw-bold mb-2"><i class="bi bi-cpu-fill text-danger"></i> Сканер целостности ядра и защиты от бэкдоров</h5>
            <?php if (!$integrityReport['clean']): ?>
              <div class="alert alert-danger mb-3">
                <?php foreach ($integrityReport['suspicious'] as $sp): ?>
                  <div>🚨 <b><?= htmlspecialchars($sp['file']) ?></b>: <?= htmlspecialchars($sp['issue']) ?></div>
                <?php endforeach; ?>
              </div>
            <?php else: ?>
              <p class="text-success small mb-2">✓ Все системные файлы проверены, посторонних исполняемых скриптов в <code>uploads/</code> и сигнатур веб-шеллов не обнаружено.</p>
            <?php endif; ?>
            <div class="row g-2 small font-monospace">
              <?php foreach ($integrityReport['core_hashes'] as $fName => $fHash): ?>
                <div class="col-md-6"><span class="badge bg-light text-dark border"><?= htmlspecialchars($fName) ?></span> <span class="text-muted">SHA256: <?= substr($fHash, 0, 20) ?>…</span></div>
              <?php endforeach; ?>
            </div>
          </div>
        </div>

        <div class="card border-0 shadow-sm rounded-4">
          <div class="card-body p-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
              <h5 class="fw-bold mb-0"><i class="bi bi-activity text-danger"></i> Журнал входящих соединений (последние 120)</h5>
              <form method="post">
                <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                <button type="submit" name="clear_security_logs" class="btn btn-outline-secondary btn-sm rounded-pill">Очистить журнал</button>
              </form>
            </div>
            <div class="table-responsive" style="max-height:480px;">
              <table class="table table-sm align-middle small">
                <thead class="table-light">
                  <tr><th>Время</th><th>IP-адрес</th><th>VPN / Proxy</th><th>Метод / URL</th><th>Статус / Угроза</th><th>Действие</th></tr>
                </thead>
                <tbody>
                  <?php foreach ($secLogs as $lg):
                    $isCurrentlyBlocked = isset($blockedIpMap[$lg['ip_address']]);
                  ?>
                    <tr class="<?= $lg['action_taken'] === 'blocked' ? 'table-danger' : ($lg['is_vpn'] ? 'table-warning' : '') ?>">
                      <td class="text-muted text-nowrap"><?= htmlspecialchars($lg['created_at']) ?></td>
                      <td class="fw-bold font-monospace"><?= htmlspecialchars($lg['ip_address']) ?></td>
                      <td>
                        <?php if ($lg['is_vpn']): ?>
                          <span class="badge bg-warning text-dark" title="<?= htmlspecialchars($lg['vpn_reason']) ?>">🛡️ VPN / Proxy</span>
                        <?php else: ?>
                          <span class="text-muted">Прямое</span>
                        <?php endif; ?>
                      </td>
                      <td class="text-truncate" style="max-width:260px;"><span class="badge bg-secondary"><?= htmlspecialchars($lg['request_method']) ?></span> <?= htmlspecialchars($lg['request_uri']) ?></td>
                      <td>
                        <?php if ($lg['action_taken'] === 'blocked'): ?>
                          <span class="badge bg-danger">Заблокирован (<?= htmlspecialchars($lg['threat_type']) ?>)</span>
                        <?php else: ?>
                          <span class="badge bg-success-subtle text-success">Разрешён</span>
                        <?php endif; ?>
                      </td>
                      <td>
                        <?php if ($isCurrentlyBlocked): ?>
                          <form method="post" class="d-inline">
                            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                            <input type="hidden" name="ip_address" value="<?= htmlspecialchars($lg['ip_address']) ?>">
                            <button type="submit" name="unblock_ip_action" class="btn btn-outline-success btn-sm py-0 px-2 rounded-pill">Разблокировать</button>
                          </form>
                        <?php else: ?>
                          <form method="post" class="d-inline">
                            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                            <input type="hidden" name="ip_address" value="<?= htmlspecialchars($lg['ip_address']) ?>">
                            <input type="hidden" name="ban_reason" value="<?= $lg['is_vpn'] ? 'Блокировка VPN-подключения из журнала' : 'Индивидуальная блокировка из журнала' ?>">
                            <button type="submit" name="block_ip_action" class="btn btn-outline-danger btn-sm py-0 px-2 rounded-pill">Заблокировать IP</button>
                          </form>
                        <?php endif; ?>
                      </td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      <?php elseif ($tab === 'backups'):
        $serverBackups = alicmsListBackups(__DIR__);
        $totalBackupBytes = 0;
        foreach ($serverBackups as $sbItem) {
            $totalBackupBytes += (int)$sbItem['size_bytes'];
        }
        $bAutoEnabled = ($settings['backup_auto_enabled'] ?? '0') === '1';
        $bIntervalH   = max(1, (int)($settings['backup_interval_hours'] ?? 24));
        $bMaxKeep     = max(1, (int)($settings['backup_max_keep'] ?? 10));
        $bLastRunTs   = (int)($settings['backup_last_run_ts'] ?? 0);
        $bLastStatus  = (string)($settings['backup_last_status'] ?? '');
        $nextRunText  = 'Отключено';
        if ($bAutoEnabled) {
            if ($bLastRunTs <= 0) {
                $nextRunText = 'При ближайшем обращении к сайту';
            } else {
                $nextTs = $bLastRunTs + ($bIntervalH * 3600);
                $nextRunText = ($nextTs <= time()) ? 'Готово к запуску' : date('d.m.Y H:i', $nextTs);
            }
        }
      ?>
        <!-- ВКЛАДКА 8: ПОЛНОЕ РЕЗЕРВНОЕ КОПИРОВАНИЕ (САЙТ + БАЗА ДАННЫХ), ВОССТАНОВЛЕНИЕ И РАСПИСАНИЕ -->
        <div class="row g-3 mb-4">
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Архивов на сервере</div>
              <div class="fs-4 fw-bold text-primary"><?= count($serverBackups) ?> <span class="fs-6 fw-normal text-muted">/ макс. <?= $bMaxKeep ?></span></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Занято места в <code>backups/</code></div>
              <div class="fs-4 fw-bold text-dark"><?= htmlspecialchars(alicmsFormatBytes($totalBackupBytes)) ?></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Авто-бэкап по расписанию</div>
              <div class="fs-5 fw-bold <?= $bAutoEnabled ? 'text-success' : 'text-secondary' ?>">
                <?= $bAutoEnabled ? '✓ Включён (каждые ' . $bIntervalH . ' ч.)' : '⏸ Выключен' ?>
              </div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Следующий авто-бэкап</div>
              <div class="fs-6 fw-bold text-dark mt-1"><?= htmlspecialchars($nextRunText) ?></div>
            </div>
          </div>
        </div>

        <div class="row g-4 mb-4">
          <!-- Блок 1: Создание полного бэкапа вручную + загрузка архива на сервер -->
          <div class="col-lg-6">
            <div class="card border-0 shadow-sm rounded-4 h-100">
              <div class="card-body p-4 d-flex flex-column justify-content-between">
                <div>
                  <h5 class="fw-bold mb-2"><i class="bi bi-archive-fill text-primary"></i> Полный бэкап сайта и базы данных</h5>
                  <p class="text-muted small mb-3">
                    Система создаст единый ZIP-архив в защищённой директории <code>/backups/</code>, включающий:
                    полный SQL-дамп всех таблиц базы данных (<code>database.sql</code>), все PHP-скрипты ядра, темы, конфигурацию и загруженные медиафайлы (<code>uploads/</code>).
                  </p>
                  <form method="post" class="mb-4">
                    <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                    <button type="submit" name="create_full_backup" class="btn btn-primary btn-lg rounded-pill px-4 fw-bold w-100 shadow-sm">
                      <i class="bi bi-cloud-arrow-down-fill"></i> Создать полный бэкап (Сайт + БД) сейчас
                    </button>
                  </form>
                </div>

                <div class="pt-3 border-top">
                  <h6 class="fw-bold mb-2"><i class="bi bi-upload text-secondary"></i> Загрузить архив бэкапа на сервер</h6>
                  <form method="post" enctype="multipart/form-data" class="row g-2 align-items-center">
                    <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                    <div class="col-sm-8">
                      <input type="file" name="backup_zip" accept=".zip" class="form-control form-control-sm" required>
                    </div>
                    <div class="col-sm-4">
                      <button type="submit" name="upload_backup_file" class="btn btn-outline-dark btn-sm w-100 rounded-pill fw-bold">
                        Загрузить .ZIP
                      </button>
                    </div>
                  </form>
                </div>
              </div>
            </div>
          </div>

          <!-- Блок 2: Автоматический бэкап по расписанию -->
          <div class="col-lg-6">
            <div class="card border-0 shadow-sm rounded-4 h-100">
              <div class="card-body p-4">
                <h5 class="fw-bold mb-2"><i class="bi bi-clock-history text-success"></i> Автоматический бэкап по расписанию</h5>
                <p class="text-muted small mb-3">
                  Встроенный планировщик автоматически создаёт полную резервную копию сайта и базы данных через заданный интервал и удаляет устаревшие копии сверх лимита.
                </p>
                <form method="post">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <div class="form-check form-switch mb-3">
                    <input class="form-check-input" type="checkbox" name="backup_auto_enabled" id="backupAutoEn" <?= $bAutoEnabled ? 'checked' : '' ?>>
                    <label class="form-check-label fw-bold" for="backupAutoEn">Включить автоматическое резервное копирование по расписанию</label>
                  </div>

                  <div class="row g-3 mb-3">
                    <div class="col-md-6">
                      <label class="form-label small fw-bold">Периодичность создания бэкапа</label>
                      <select name="backup_interval_hours" class="form-select form-select-sm">
                        <?php
                          $intervals = [
                              1   => 'Каждый 1 час',
                              3   => 'Каждые 3 часа',
                              6   => 'Каждые 6 часов',
                              12  => 'Каждые 12 часов',
                              24  => 'Раз в сутки (каждые 24 часа)',
                              72  => 'Раз в 3 дня (72 часа)',
                              168 => 'Раз в неделю (168 часов)',
                              720 => 'Раз в месяц (30 дней)',
                          ];
                          foreach ($intervals as $hrs => $lbl):
                        ?>
                          <option value="<?= $hrs ?>" <?= $bIntervalH === $hrs ? 'selected' : '' ?>><?= $lbl ?></option>
                        <?php endforeach; ?>
                      </select>
                    </div>
                    <div class="col-md-6">
                      <label class="form-label small fw-bold">Хранить последних копий (ротация)</label>
                      <input type="number" name="backup_max_keep" min="1" max="100" value="<?= $bMaxKeep ?>" class="form-control form-control-sm">
                      <div class="form-text small">Старые копии сверх лимита удаляются автоматически.</div>
                    </div>
                  </div>

                  <?php if ($bLastRunTs > 0 || $bLastStatus !== ''): ?>
                    <div class="alert alert-light border py-2 px-3 small mb-3">
                      <div><b>Последний запуск:</b> <?= $bLastRunTs > 0 ? date('d.m.Y H:i:s', $bLastRunTs) : '—' ?></div>
                      <?php if ($bLastStatus !== ''): ?>
                        <div class="text-muted text-truncate"><b>Статус:</b> <?= htmlspecialchars($bLastStatus) ?></div>
                      <?php endif; ?>
                    </div>
                  <?php endif; ?>

                  <button type="submit" name="save_backup_schedule" class="btn btn-success rounded-pill px-4 fw-bold">
                    <i class="bi bi-check2-circle"></i> Сохранить расписание
                  </button>
                </form>
              </div>
            </div>
          </div>
        </div>

        <!-- Блок 3: Список резервных копий на сервере и восстановление -->
        <div class="card border-0 shadow-sm rounded-4">
          <div class="card-body p-4">
            <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
              <div>
                <h5 class="fw-bold mb-0"><i class="bi bi-hdd-stack-fill text-dark"></i> Резервные копии на сервере (восстановление в 1 клик)</h5>
                <div class="text-muted small">Выберите архив на сервере, режим восстановления (Сайт + БД, только БД или только файлы) и нажмите «Восстановить».</div>
              </div>
            </div>

            <?php if (empty($serverBackups)): ?>
              <div class="text-center py-5 text-muted">
                <i class="bi bi-archive fs-1 d-block mb-2 opacity-50"></i>
                На сервере пока нет ни одной резервной копии. Нажмите <b>«Создать полный бэкап (Сайт + БД) сейчас»</b> выше.
              </div>
            <?php else: ?>
              <div class="table-responsive">
                <table class="table table-hover align-middle small">
                  <thead class="table-light">
                    <tr>
                      <th>Файл архива на сервере</th>
                      <th>Тип</th>
                      <th>Версия CMS</th>
                      <th>Файлов</th>
                      <th>Размер</th>
                      <th>Дата создания</th>
                      <th class="text-end">Восстановление и управление</th>
                    </tr>
                  </thead>
                  <tbody>
                    <?php foreach ($serverBackups as $bk): ?>
                      <tr>
                        <td class="fw-bold font-monospace text-primary">
                          <i class="bi bi-file-earmark-zip-fill text-warning"></i> <?= htmlspecialchars($bk['filename']) ?>
                        </td>
                        <td>
                          <?php if ($bk['type'] === 'auto'): ?>
                            <span class="badge bg-success-subtle text-success border border-success-subtle">Авто (расписание)</span>
                          <?php else: ?>
                            <span class="badge bg-primary-subtle text-primary border border-primary-subtle">Ручной</span>
                          <?php endif; ?>
                        </td>
                        <td><span class="badge bg-light text-dark border">v<?= htmlspecialchars($bk['version']) ?></span></td>
                        <td><?= (int)$bk['files_count'] ?> шт.</td>
                        <td class="fw-semibold"><?= htmlspecialchars(alicmsFormatBytes((int)$bk['size_bytes'])) ?></td>
                        <td class="text-muted text-nowrap"><?= htmlspecialchars($bk['created_at']) ?></td>
                        <td class="text-end text-nowrap">
                          <form method="post" class="d-inline-flex align-items-center gap-1" onsubmit="return confirm('ВНИМАНИЕ! Текущие файлы сайта и/или таблицы базы данных будут перезаписаны данными из резервной копии «<?= htmlspecialchars($bk['filename'], ENT_QUOTES) ?>». Продолжить восстановление?');">
                            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                            <input type="hidden" name="backup_filename" value="<?= htmlspecialchars($bk['filename']) ?>">
                            <select name="restore_scope" class="form-select form-select-sm d-inline-block w-auto" title="Режим восстановления">
                              <option value="full">Сайт + БД</option>
                              <option value="db_only">Только БД</option>
                              <option value="files_only">Только файлы</option>
                            </select>
                            <button type="submit" name="restore_from_backup" class="btn btn-warning btn-sm rounded-pill fw-bold px-3">
                              <i class="bi bi-arrow-counterclockwise"></i> Восстановить
                            </button>
                          </form>

                          <a href="?tab=backups&download_backup=<?= urlencode($bk['filename']) ?>" class="btn btn-outline-primary btn-sm rounded-pill ms-1" title="Скачать архив на компьютер">
                            <i class="bi bi-download"></i>
                          </a>

                          <form method="post" class="d-inline ms-1" onsubmit="return confirm('Удалить резервную копию «<?= htmlspecialchars($bk['filename'], ENT_QUOTES) ?>» с сервера?');">
                            <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                            <input type="hidden" name="backup_filename" value="<?= htmlspecialchars($bk['filename']) ?>">
                            <button type="submit" name="delete_backup_file" class="btn btn-outline-danger btn-sm rounded-pill" title="Удалить архив">
                              <i class="bi bi-trash"></i>
                            </button>
                          </form>
                        </td>
                      </tr>
                    <?php endforeach; ?>
                  </tbody>
                </table>
              </div>
            <?php endif; ?>
          </div>
        </div>
      <?php elseif ($tab === 'files'):
        $fmReqDir = (string)($_POST['fm_dir'] ?? ($_GET['fm_dir'] ?? ''));
        $fmCurAbs = alicmsFmResolvePath($fmReqDir, __DIR__);
        if ($fmCurAbs === null || !is_dir($fmCurAbs)) {
            $fmCurAbs = realpath(__DIR__);
        }
        $fmCurRel = alicmsFmNormalizeRel($fmCurAbs, __DIR__);
        $fmSearch = trim((string)($_GET['fm_q'] ?? ''));

        $fmEditRel = (string)($_GET['fm_edit'] ?? '');
        $fmEditAbs = ($fmEditRel !== '') ? alicmsFmResolvePath($fmEditRel, __DIR__) : null;
        $fmIsEditing = ($fmEditAbs !== null && is_file($fmEditAbs));

        $fmViewRel = (string)($_GET['fm_view'] ?? '');
        $fmViewAbs = ($fmViewRel !== '') ? alicmsFmResolvePath($fmViewRel, __DIR__) : null;
        $fmIsViewing = ($fmViewAbs !== null && is_file($fmViewAbs));

        $fmDirs = [];
        $fmFilesList = [];
        $fmTotalBytes = 0;
        $rawEntries = @scandir($fmCurAbs);
        if (is_array($rawEntries)) {
            foreach ($rawEntries as $entry) {
                if ($entry === '.' || $entry === '..') continue;
                if ($fmSearch !== '' && stripos($entry, $fmSearch) === false) continue;

                $fullEntry = $fmCurAbs . DIRECTORY_SEPARATOR . $entry;
                $relEntry = ($fmCurRel !== '' ? $fmCurRel . '/' : '') . $entry;
                $isDir = is_dir($fullEntry);
                $size = $isDir ? 0 : (int)@filesize($fullEntry);
                $mtime = (int)@filemtime($fullEntry);
                $perms = @fileperms($fullEntry);
                $permStr = ($perms !== false) ? substr(sprintf('%o', $perms), -4) : '----';
                $ext = $isDir ? '' : strtolower(pathinfo($entry, PATHINFO_EXTENSION));
                if ($ext === '' && strncmp($entry, '.', 1) === 0 && strlen($entry) > 1) {
                    $ext = ltrim(strtolower($entry), '.');
                }

                $rowItem = [
                    'name'     => $entry,
                    'rel'      => $relEntry,
                    'is_dir'   => $isDir,
                    'size'     => $size,
                    'mtime'    => $mtime,
                    'perms'    => $permStr,
                    'ext'      => $ext,
                    'editable' => !$isDir && alicmsFmIsEditableExt($ext),
                    'is_image' => !$isDir && alicmsFmIsImageExt($ext),
                    'is_zip'   => !$isDir && ($ext === 'zip'),
                ];
                if ($isDir) {
                    $fmDirs[] = $rowItem;
                } else {
                    $fmFilesList[] = $rowItem;
                    $fmTotalBytes += $size;
                }
            }
        }
        usort($fmDirs, function ($a, $b) { return strcasecmp($a['name'], $b['name']); });
        usort($fmFilesList, function ($a, $b) { return strcasecmp($a['name'], $b['name']); });
        $fmAllItems = array_merge($fmDirs, $fmFilesList);

        $diskFree = @disk_free_space($fmCurAbs);
        $diskTotal = @disk_total_space($fmCurAbs);
      ?>
        <!-- ВКЛАДКА 9: ПОЛНОФУНКЦИОНАЛЬНЫЙ ФАЙЛОВЫЙ МЕНЕДЖЕР СЕРВЕРА -->
        <div class="row g-3 mb-4">
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Текущая директория</div>
              <div class="fs-6 fw-bold font-monospace text-primary text-truncate mt-1" title="/<?= htmlspecialchars($fmCurRel) ?>">
                /<?= htmlspecialchars($fmCurRel) ?>
              </div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Папок / Файлов в каталоге</div>
              <div class="fs-4 fw-bold text-dark"><?= count($fmDirs) ?> <span class="fs-6 fw-normal text-muted">папок</span> / <?= count($fmFilesList) ?> <span class="fs-6 fw-normal text-muted">файлов</span></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Объём файлов в папке</div>
              <div class="fs-4 fw-bold text-dark"><?= htmlspecialchars(alicmsFormatBytes($fmTotalBytes)) ?></div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card border-0 shadow-sm rounded-4 p-3 bg-white h-100">
              <div class="text-muted small">Свободно на диске сервера</div>
              <div class="fs-5 fw-bold text-success mt-1">
                <?= ($diskFree !== false) ? htmlspecialchars(alicmsFormatBytes((int)$diskFree)) : '—' ?>
                <?php if ($diskTotal !== false && $diskTotal > 0): ?>
                  <span class="fs-6 fw-normal text-muted">/ <?= htmlspecialchars(alicmsFormatBytes((int)$diskTotal)) ?></span>
                <?php endif; ?>
              </div>
            </div>
          </div>
        </div>

        <?php if ($fmIsEditing):
          $editRaw = @file_get_contents($fmEditAbs);
          if ($editRaw === false) $editRaw = '';
          $editNormRel = alicmsFmNormalizeRel($fmEditAbs, __DIR__);
          $editParentRel = dirname($editNormRel);
          if ($editParentRel === '.') $editParentRel = '';
        ?>
          <!-- Встроенный редактор кода и текстовых файлов -->
          <div class="card border-0 shadow-sm rounded-4 mb-4 border-start border-4 border-primary">
            <div class="card-body p-4">
              <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
                <div>
                  <h5 class="fw-bold mb-0"><i class="bi bi-code-square text-primary"></i> Редактирование файла: <span class="font-monospace text-primary">/<?= htmlspecialchars($editNormRel) ?></span></h5>
                  <div class="text-muted small">Размер: <?= htmlspecialchars(alicmsFormatBytes((int)filesize($fmEditAbs))) ?> • Для PHP/JSON/.htaccess перед сохранением автоматически создаётся резервная копия <code>.bak</code></div>
                </div>
                <a href="?tab=files&fm_dir=<?= urlencode($editParentRel) ?>" class="btn btn-outline-secondary btn-sm rounded-pill px-3">
                  <i class="bi bi-x-lg"></i> Закрыть редактор
                </a>
              </div>
              <form method="post">
                <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($editParentRel) ?>">
                <input type="hidden" name="fm_target" value="<?= htmlspecialchars($editNormRel) ?>">
                <textarea name="fm_editor_content" rows="20" class="form-control font-monospace small bg-dark text-light p-3 rounded-3 mb-3" style="line-height:1.45; tab-size:4;" spellcheck="false"><?= htmlspecialchars($editRaw) ?></textarea>
                <div class="d-flex flex-wrap gap-2">
                  <button type="submit" name="fm_save_file_content" class="btn btn-primary rounded-pill px-4 fw-bold">
                    <i class="bi bi-save2-fill"></i> Сохранить изменения в файле
                  </button>
                  <a href="?tab=files&fm_dir=<?= urlencode($editParentRel) ?>" class="btn btn-light border rounded-pill px-4">Отмена</a>
                </div>
              </form>
            </div>
          </div>
        <?php endif; ?>

        <?php if ($fmIsViewing):
          $viewNormRel = alicmsFmNormalizeRel($fmViewAbs, __DIR__);
          $viewParentRel = dirname($viewNormRel);
          if ($viewParentRel === '.') $viewParentRel = '';
          $viewExt = strtolower(pathinfo($fmViewAbs, PATHINFO_EXTENSION));
        ?>
          <!-- Предпросмотр файла -->
          <div class="card border-0 shadow-sm rounded-4 mb-4 border-start border-4 border-info">
            <div class="card-body p-4">
              <div class="d-flex justify-content-between align-items-center mb-3">
                <h5 class="fw-bold mb-0"><i class="bi bi-eye-fill text-info"></i> Просмотр файла: <span class="font-monospace">/<?= htmlspecialchars($viewNormRel) ?></span></h5>
                <a href="?tab=files&fm_dir=<?= urlencode($viewParentRel) ?>" class="btn btn-outline-secondary btn-sm rounded-pill px-3"><i class="bi bi-x-lg"></i> Закрыть</a>
              </div>
              <?php if (alicmsFmIsImageExt($viewExt)): ?>
                <div class="text-center bg-light p-3 rounded-3 border">
                  <img src="<?= htmlspecialchars($viewNormRel) ?>?v=<?= time() ?>" alt="" class="img-fluid rounded shadow-sm" style="max-height:420px;">
                </div>
              <?php else:
                $previewTxt = @file_get_contents($fmViewAbs, false, null, 0, 65536);
              ?>
                <pre class="bg-light border rounded-3 p-3 small font-monospace mb-0" style="max-height:380px; overflow:auto;"><?= htmlspecialchars((string)$previewTxt) ?></pre>
              <?php endif; ?>
            </div>
          </div>
        <?php endif; ?>

        <!-- Панель инструментов файлового менеджера -->
        <div class="card border-0 shadow-sm rounded-4 mb-4">
          <div class="card-body p-3 p-md-4">
            <!-- Хлебные крошки + поиск -->
            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 pb-3 mb-3 border-bottom">
              <nav aria-label="breadcrumb">
                <ol class="breadcrumb mb-0 bg-light px-3 py-2 rounded-pill small">
                  <li class="breadcrumb-item">
                    <a href="?tab=files&fm_dir=" class="text-decoration-none fw-bold"><i class="bi bi-hdd-fill text-warning"></i> Корень сайта</a>
                  </li>
                  <?php
                    if ($fmCurRel !== '') {
                        $crumbs = explode('/', $fmCurRel);
                        $acc = '';
                        foreach ($crumbs as $idxC => $cPart) {
                            $acc = ($acc !== '' ? $acc . '/' : '') . $cPart;
                            $isLastC = ($idxC === count($crumbs) - 1);
                            if ($isLastC) {
                                echo '<li class="breadcrumb-item active font-monospace fw-bold" aria-current="page">' . htmlspecialchars($cPart) . '</li>';
                            } else {
                                echo '<li class="breadcrumb-item font-monospace"><a href="?tab=files&fm_dir=' . urlencode($acc) . '" class="text-decoration-none">' . htmlspecialchars($cPart) . '</a></li>';
                            }
                        }
                    }
                  ?>
                </ol>
              </nav>

              <form method="get" class="d-flex align-items-center gap-2">
                <input type="hidden" name="tab" value="files">
                <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">
                <input type="text" name="fm_q" value="<?= htmlspecialchars($fmSearch) ?>" class="form-control form-control-sm rounded-pill" placeholder="Поиск в текущей папке...">
                <button type="submit" class="btn btn-dark btn-sm rounded-pill px-3"><i class="bi bi-search"></i></button>
                <?php if ($fmSearch !== ''): ?>
                  <a href="?tab=files&fm_dir=<?= urlencode($fmCurRel) ?>" class="btn btn-outline-secondary btn-sm rounded-pill">Сброс</a>
                <?php endif; ?>
              </form>
            </div>

            <!-- Быстрые действия: Создать папку, Создать файл, Загрузить файлы -->
            <div class="row g-3">
              <div class="col-lg-4">
                <form method="post" class="d-flex gap-2">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">
                  <input type="text" name="folder_name" class="form-control form-control-sm" placeholder="Имя новой папки..." required>
                  <button type="submit" name="fm_create_folder" class="btn btn-warning btn-sm fw-bold text-nowrap rounded-pill px-3">
                    <i class="bi bi-folder-plus"></i> + Папка
                  </button>
                </form>
              </div>

              <div class="col-lg-4">
                <form method="post" class="d-flex gap-2">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">
                  <input type="text" name="file_name" class="form-control form-control-sm" placeholder="Имя файла (напр. note.txt)..." required>
                  <button type="submit" name="fm_create_file" class="btn btn-outline-primary btn-sm fw-bold text-nowrap rounded-pill px-3">
                    <i class="bi bi-file-earmark-plus"></i> + Файл
                  </button>
                </form>
              </div>

              <div class="col-lg-4">
                <form method="post" enctype="multipart/form-data" class="d-flex gap-2">
                  <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
                  <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">
                  <input type="file" name="fm_uploads[]" multiple class="form-control form-control-sm" required>
                  <button type="submit" name="fm_upload_files" class="btn btn-success btn-sm fw-bold text-nowrap rounded-pill px-3">
                    <i class="bi bi-upload"></i> Загрузить
                  </button>
                </form>
              </div>
            </div>
          </div>
        </div>

        <!-- Таблица файлов и директорий -->
        <div class="card border-0 shadow-sm rounded-4">
          <div class="card-body p-4">
            <form method="post" id="fmBulkForm" onsubmit="return confirm('Удалить все отмеченные файлы и папки?');">
              <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
              <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">

              <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
                <div class="d-flex align-items-center gap-2">
                  <?php if ($fmCurRel !== ''):
                    $parentRel = dirname($fmCurRel);
                    if ($parentRel === '.') $parentRel = '';
                  ?>
                    <a href="?tab=files&fm_dir=<?= urlencode($parentRel) ?>" class="btn btn-outline-dark btn-sm rounded-pill px-3 fw-bold">
                      <i class="bi bi-arrow-up-circle"></i> На уровень вверх
                    </a>
                  <?php endif; ?>
                  <button type="submit" name="fm_bulk_delete" class="btn btn-outline-danger btn-sm rounded-pill px-3">
                    <i class="bi bi-trash"></i> Удалить отмеченные
                  </button>
                </div>
                <div class="text-muted small">
                  Клик по папке открывает её • Доступны правка кода, переименование, копирование, CHMOD, ZIP-архивация и скачивание
                </div>
              </div>

              <div class="table-responsive">
                <table class="table table-hover align-middle small mb-0">
                  <thead class="table-light">
                    <tr>
                      <th style="width:32px;"><input type="checkbox" class="form-check-input" onclick="document.querySelectorAll('.fm-chk').forEach(c => c.checked = this.checked)"></th>
                      <th>Имя файла / директории</th>
                      <th>Размер</th>
                      <th>Права (CHMOD)</th>
                      <th>Изменён</th>
                      <th class="text-end">Действия</th>
                    </tr>
                  </thead>
                  <tbody>
                    <?php if (empty($fmAllItems)): ?>
                      <tr>
                        <td colspan="6" class="text-center py-5 text-muted">
                          <i class="bi bi-folder2 fs-1 d-block mb-2 opacity-50"></i>
                          Эта директория пуста.
                        </td>
                      </tr>
                    <?php else: ?>
                      <?php foreach ($fmAllItems as $item):
                        $safeJsName = htmlspecialchars($item['name'], ENT_QUOTES);
                        $safeRel = htmlspecialchars($item['rel'], ENT_QUOTES);
                        $iconCls = 'bi-file-earmark text-secondary';
                        if ($item['is_dir']) $iconCls = 'bi-folder-fill text-warning fs-5';
                        elseif ($item['ext'] === 'php') $iconCls = 'bi-filetype-php text-primary fs-5';
                        elseif ($item['is_image']) $iconCls = 'bi-file-earmark-image text-success fs-5';
                        elseif ($item['is_zip']) $iconCls = 'bi-file-earmark-zip-fill text-danger fs-5';
                        elseif (in_array($item['ext'], ['css', 'js', 'html', 'htm', 'json', 'sql'], true)) $iconCls = 'bi-file-earmark-code text-info fs-5';
                      ?>
                        <tr>
                          <td>
                            <input type="checkbox" name="fm_selected[]" value="<?= htmlspecialchars($item['rel']) ?>" class="form-check-input fm-chk">
                          </td>
                          <td class="font-monospace fw-semibold">
                            <?php if ($item['is_dir']): ?>
                              <a href="?tab=files&fm_dir=<?= urlencode($item['rel']) ?>" class="text-decoration-none text-dark d-inline-flex align-items-center gap-2">
                                <i class="bi <?= $iconCls ?>"></i>
                                <span><?= htmlspecialchars($item['name']) ?></span>
                              </a>
                            <?php else: ?>
                              <span class="d-inline-flex align-items-center gap-2">
                                <i class="bi <?= $iconCls ?>"></i>
                                <span><?= htmlspecialchars($item['name']) ?></span>
                              </span>
                            <?php endif; ?>
                          </td>
                          <td class="text-muted">
                            <?= $item['is_dir'] ? '<span class="badge bg-light text-secondary border">Папка</span>' : htmlspecialchars(alicmsFormatBytes((int)$item['size'])) ?>
                          </td>
                          <td>
                            <button type="button" class="btn btn-light btn-sm border font-monospace py-0 px-2"
                                    onclick="fmOpenActionModal('chmod', '<?= $safeRel ?>', '<?= $safeJsName ?>', '<?= htmlspecialchars($item['perms'], ENT_QUOTES) ?>')"
                                    title="Изменить права доступа CHMOD">
                              <?= htmlspecialchars($item['perms']) ?>
                            </button>
                          </td>
                          <td class="text-muted text-nowrap">
                            <?= $item['mtime'] > 0 ? date('d.m.Y H:i', $item['mtime']) : '—' ?>
                          </td>
                          <td class="text-end text-nowrap">
                            <?php if (!$item['is_dir'] && $item['editable']): ?>
                              <a href="?tab=files&fm_dir=<?= urlencode($fmCurRel) ?>&fm_edit=<?= urlencode($item['rel']) ?>" class="btn btn-outline-primary btn-sm rounded-pill py-0 px-2" title="Редактировать код/текст">
                                <i class="bi bi-pencil-square"></i> Править
                              </a>
                            <?php endif; ?>

                            <?php if (!$item['is_dir'] && ($item['is_image'] || !$item['editable']) && !$item['is_zip']): ?>
                              <a href="?tab=files&fm_dir=<?= urlencode($fmCurRel) ?>&fm_view=<?= urlencode($item['rel']) ?>" class="btn btn-outline-info btn-sm rounded-pill py-0 px-2" title="Просмотр">
                                <i class="bi bi-eye"></i>
                              </a>
                            <?php endif; ?>

                            <button type="button" class="btn btn-outline-secondary btn-sm rounded-pill py-0 px-2"
                                    onclick="fmOpenActionModal('rename', '<?= $safeRel ?>', '<?= $safeJsName ?>', '')"
                                    title="Переименовать">
                              <i class="bi bi-input-cursor-text"></i>
                            </button>

                            <button type="button" class="btn btn-outline-secondary btn-sm rounded-pill py-0 px-2"
                                    onclick="fmOpenActionModal('copy', '<?= $safeRel ?>', '<?= $safeJsName ?>', '')"
                                    title="Копировать">
                              <i class="bi bi-files"></i>
                            </button>

                            <button type="button" class="btn btn-outline-dark btn-sm rounded-pill py-0 px-2"
                                    onclick="fmSubmitSingleAction('fm_zip_item', '<?= $safeRel ?>')"
                                    title="Упаковать в ZIP">
                              <i class="bi bi-file-zip"></i>
                            </button>

                            <?php if ($item['is_zip']): ?>
                              <button type="button" class="btn btn-outline-success btn-sm rounded-pill py-0 px-2"
                                      onclick="if(confirm('Распаковать архив «<?= $safeJsName ?>» в текущую директорию?')) fmSubmitSingleAction('fm_unzip_item', '<?= $safeRel ?>')"
                                      title="Распаковать ZIP">
                                <i class="bi bi-box-arrow-up-right"></i> Распаковать
                              </button>
                            <?php endif; ?>

                            <?php if (!$item['is_dir']): ?>
                              <a href="?tab=files&fm_dir=<?= urlencode($fmCurRel) ?>&fm_download=<?= urlencode($item['rel']) ?>" class="btn btn-outline-primary btn-sm rounded-pill py-0 px-2" title="Скачать файл">
                                <i class="bi bi-download"></i>
                              </a>
                            <?php endif; ?>

                            <button type="button" class="btn btn-outline-danger btn-sm rounded-pill py-0 px-2"
                                    onclick="if(confirm('Удалить «<?= $safeJsName ?>»?')) fmSubmitSingleAction('fm_delete_item', '<?= $safeRel ?>')"
                                    title="Удалить">
                              <i class="bi bi-trash"></i>
                            </button>
                          </td>
                        </tr>
                      <?php endforeach; ?>
                    <?php endif; ?>
                  </tbody>
                </table>
              </div>
            </form>

            <!-- Скрытая форма для одиночных POST-действий (ZIP, Unzip, Delete) -->
            <form method="post" id="fmSingleActionForm" class="d-none">
              <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
              <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">
              <input type="hidden" name="fm_target" id="fmSingleTarget" value="">
              <input type="hidden" name="" id="fmSingleSubmitName" value="1">
            </form>
          </div>
        </div>

        <!-- Модальное окно Переименования / Копирования / CHMOD -->
        <div class="modal fade" id="fmActionModal" tabindex="-1" aria-hidden="true">
          <div class="modal-dialog modal-dialog-centered">
            <form method="post" class="modal-content rounded-4 border-0 shadow">
              <input type="hidden" name="csrf" value="<?= $_SESSION['csrf_token'] ?>">
              <input type="hidden" name="fm_dir" value="<?= htmlspecialchars($fmCurRel) ?>">
              <input type="hidden" name="fm_target" id="fmModalTarget" value="">
              <div class="modal-header">
                <h5 class="modal-title fw-bold" id="fmModalTitle">Действие с объектом</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
              </div>
              <div class="modal-body">
                <div id="fmModalRenameBlock" class="d-none">
                  <label class="form-label small fw-bold">Новое имя файла или папки</label>
                  <input type="text" name="new_name" id="fmModalNewName" class="form-control">
                </div>
                <div id="fmModalCopyBlock" class="d-none">
                  <label class="form-label small fw-bold">Имя создаваемой копии</label>
                  <input type="text" name="copy_name" id="fmModalCopyName" class="form-control">
                </div>
                <div id="fmModalChmodBlock" class="d-none">
                  <label class="form-label small fw-bold">Права доступа CHMOD (восьмеричный код)</label>
                  <input type="text" name="chmod_mode" id="fmModalChmod" class="form-control font-monospace" placeholder="0644">
                  <div class="form-text small">Стандартные значения: <code>0644</code> для файлов, <code>0755</code> для папок.</div>
                </div>
              </div>
              <div class="modal-footer">
                <button type="button" class="btn btn-light border rounded-pill px-3" data-bs-dismiss="modal">Отмена</button>
                <button type="submit" name="fm_rename_item" id="fmModalSubmitBtn" class="btn btn-primary rounded-pill px-4 fw-bold">Применить</button>
              </div>
            </form>
          </div>
        </div>

        <script>
          function fmSubmitSingleAction(actionName, targetRel) {
            const form = document.getElementById('fmSingleActionForm');
            document.getElementById('fmSingleTarget').value = targetRel;
            const inp = document.getElementById('fmSingleSubmitName');
            inp.name = actionName;
            form.submit();
          }
          function fmOpenActionModal(mode, targetRel, currentName, currentPerms) {
            document.getElementById('fmModalTarget').value = targetRel;
            const rBlk = document.getElementById('fmModalRenameBlock');
            const cBlk = document.getElementById('fmModalCopyBlock');
            const mBlk = document.getElementById('fmModalChmodBlock');
            const btn  = document.getElementById('fmModalSubmitBtn');
            const ttl  = document.getElementById('fmModalTitle');

            rBlk.classList.add('d-none');
            cBlk.classList.add('d-none');
            mBlk.classList.add('d-none');

            if (mode === 'rename') {
              ttl.textContent = 'Переименовать: ' + currentName;
              rBlk.classList.remove('d-none');
              document.getElementById('fmModalNewName').value = currentName;
              btn.name = 'fm_rename_item';
            } else if (mode === 'copy') {
              ttl.textContent = 'Копировать: ' + currentName;
              cBlk.classList.remove('d-none');
              document.getElementById('fmModalCopyName').value = 'copy_' + currentName;
              btn.name = 'fm_copy_item';
            } else if (mode === 'chmod') {
              ttl.textContent = 'Права доступа (CHMOD): ' + currentName;
              mBlk.classList.remove('d-none');
              document.getElementById('fmModalChmod').value = currentPerms || '0644';
              btn.name = 'fm_chmod_item';
            }
            const modal = new bootstrap.Modal(document.getElementById('fmActionModal'));
            modal.show();
          }
        </script>
      <?php endif; ?>
    </div>
  </div>
<?php endif; ?>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
