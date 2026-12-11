<?php
// index.php — Витрина AliCMS v5.8.3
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

alicmsEnsureCoreSchema($pdo);

$settings = [];
foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $row) {
    $settings[$row['setting_key']] = $row['setting_val'];
}

alicmsSecurityFirewall($pdo, $settings, false);
alicmsRunScheduledBackup($pdo, $settings, __DIR__);
$ALL_CURRENCIES  = alicmsGetCurrencies($settings);
$ACTIVE_CURRENCY = alicmsResolveActiveCurrency($settings);
$themes = getColorThemes($settings);
if (isset($_GET['theme']) && isset($themes[$_GET['theme']])) {
    $_SESSION['preview_theme'] = $_GET['theme'];
}
$activeThemeKey = $_SESSION['preview_theme'] ?? ($settings['color_theme'] ?? 'ali-red');
$theme = $themes[$activeThemeKey] ?? $themes['ali-red'];

$defaultCols = (int)($settings['grid_cols'] ?? 4);
$defaultWidth = $settings['container_width'] ?? '1320px';
$headerWidthSetting = $settings['header_width'] ?? 'inherit';
$footerWidthSetting = $settings['footer_width'] ?? 'inherit';
$resolvedHeaderWidth = ($headerWidthSetting === 'inherit' || $headerWidthSetting === '') ? $defaultWidth : $headerWidthSetting;
$resolvedFooterWidth = ($footerWidthSetting === 'inherit' || $footerWidthSetting === '') ? $defaultWidth : $footerWidthSetting;
$autoBalanceGrid = ($settings['grid_auto_balance'] ?? '1') === '1';
$headerHeightPx = max(70, min(320, (int)($settings['header_height_px'] ?? 132)));

// Выход покупателя
if (isset($_GET['customer_logout'])) {
    unset($_SESSION['customer_user']);
    header('Location: index.php');
    exit;
}

if (isset($_SESSION['customer_user']) && !is_array($_SESSION['customer_user'])) {
    unset($_SESSION['customer_user']);
}
$_SESSION['cart'] = is_array($_SESSION['cart'] ?? null) ? $_SESSION['cart'] : [];
$orderSuccess = null;
$authMessage = '';
$authError = '';
$reviewNotice = '';

if (empty($_SESSION['store_csrf'])) {
    $_SESSION['store_csrf'] = bin2hex(random_bytes(32));
}
$storeCsrf = $_SESSION['store_csrf'];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postedCsrf = (string)($_POST['csrf_token'] ?? '');
    if ($postedCsrf === '' || !hash_equals($storeCsrf, $postedCsrf)) {
        http_response_code(403);
        exit('Ошибка безопасности (CSRF). Обновите страницу и повторите действие.');
    }
    // Добавление в корзину с проверкой остатка на складе
    if (isset($_POST['add_to_cart_id'])) {
        $pid = (int)$_POST['add_to_cart_id'];
        $qty = max(1, (int)($_POST['qty'] ?? 1));
        $stChk = $pdo->prepare("SELECT stock_qty FROM products WHERE id = ? AND status = 'active' LIMIT 1");
        $stChk->execute([$pid]);
        $avail = (int)$stChk->fetchColumn();
        if ($avail > 0) {
            $curInCart = (int)($_SESSION['cart'][$pid] ?? 0);
            $_SESSION['cart'][$pid] = min($avail, $curInCart + $qty);
        }
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }
    if (isset($_POST['clear_cart'])) {
        $_SESSION['cart'] = [];
        header('Location: ?view=cart');
        exit;
    }

    // Регистрация покупателя на отдельной странице
    if (isset($_POST['customer_register'])) {
        $regName = trim($_POST['reg_name'] ?? '');
        $regEmail = trim($_POST['reg_email'] ?? '');
        $regPhone = trim($_POST['reg_phone'] ?? '');
        $regPass = $_POST['reg_password'] ?? '';

        if ($regName === '' || !filter_var($regEmail, FILTER_VALIDATE_EMAIL) || strlen($regPass) < 6) {
            $authError = 'Проверьте корректность Email и длину пароля (минимум 6 символов).';
        } else {
            $chk = $pdo->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
            $chk->execute([$regEmail]);
            if ($chk->fetch()) {
                $authError = 'Пользователь с таким Email уже зарегистрирован.';
            } else {
                $hash = password_hash($regPass, PASSWORD_DEFAULT);
                $ins = $pdo->prepare("INSERT INTO users (name, email, password_hash, phone, role) VALUES (?, ?, ?, ?, 'buyer')");
                $ins->execute([$regName, $regEmail, $hash, $regPhone]);
                $newUid = (int)$pdo->lastInsertId();
                $_SESSION['customer_user'] = [
                    'id' => $newUid,
                    'name' => $regName,
                    'email' => $regEmail,
                    'phone' => $regPhone
                ];
                $authMessage = t('Регистрация прошла успешно! Добро пожаловать.');
            }
        }
    }

    // Вход покупателя с защитой от брутфорса и Session Fixation
    if (isset($_POST['customer_login'])) {
        $attempts = (int)($_SESSION['cust_login_attempts'] ?? 0);
        $lockUntil = (int)($_SESSION['cust_login_lock'] ?? 0);
        if ($lockUntil > time()) {
            $authError = t('Слишком много попыток входа. Повторите через 5 минут.');
        } else {
            $logEmail = trim($_POST['login_email'] ?? '');
            $logPass = $_POST['login_password'] ?? '';
            $uStmt = $pdo->prepare("SELECT * FROM users WHERE email = ? LIMIT 1");
            $uStmt->execute([$logEmail]);
            $uRow = $uStmt->fetch(PDO::FETCH_ASSOC);
            if ($uRow && password_verify($logPass, $uRow['password_hash'])) {
                session_regenerate_id(true);
                $_SESSION['cust_login_attempts'] = 0;
                $_SESSION['customer_user'] = [
                    'id' => (int)$uRow['id'],
                    'name' => $uRow['name'],
                    'email' => $uRow['email'],
                    'phone' => $uRow['phone'] ?? ''
                ];
                header('Location: ?view=account');
                exit;
            } else {
                $attempts++;
                $_SESSION['cust_login_attempts'] = $attempts;
                if ($attempts >= 5) {
                    $_SESSION['cust_login_lock'] = time() + 300;
                }
                $authError = t('Неверный Email или пароль.');
            }
        }
    }

    // Запрос сброса пароля покупателя по Email (v5.8.3)
    if (isset($_POST['customer_forgot_request'])) {
        $fEmail = trim($_POST['forgot_email'] ?? '');
        if (!filter_var($fEmail, FILTER_VALIDATE_EMAIL)) {
            $authError = 'Укажите корректный Email адрес.';
        } else {
            $resTok = alicmsCreatePasswordResetToken($pdo, $fEmail, 'customer');
            if (!empty($resTok['rate_limited'])) {
                $authError = $resTok['error'];
            } else {
                if (!empty($resTok['user_found'])) {
                    $resetLink = alicmsGetSiteBaseUrl() . '/index.php?view=account&reset_token=' . urlencode($resTok['raw_token']);
                    $siteTitle = htmlspecialchars($settings['site_name'] ?? 'AliCMS');
                    $htmlBody = "<div style='font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:20px;border:1px solid #eee;border-radius:10px;'>"
                              . "<h2 style='color:#ff4747;margin-top:0;'>{$siteTitle} — Восстановление пароля</h2>"
                              . "<p>Здравствуйте, " . htmlspecialchars($resTok['user']['name']) . "!</p>"
                              . "<p>Для установки нового пароля перейдите по кнопке ниже (ссылка действительна 30 минут):</p>"
                              . "<p><a href='" . htmlspecialchars($resetLink) . "' style='display:inline-block;padding:12px 24px;background:#ff4747;color:#fff;text-decoration:none;border-radius:24px;font-weight:bold;'>Сбросить пароль</a></p>"
                              . "<p style='font-size:12px;color:#666;'>Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо.</p>"
                              . "</div>";
                    $mailRes = alicmsSendEmail($settings, $resTok['user']['email'], ($settings['site_name'] ?? 'AliCMS') . ': Восстановление пароля', $htmlBody);
                    if (!$mailRes['ok']) {
                        $authError = 'Не удалось отправить письмо восстановления: ' . $mailRes['error'];
                    } else {
                        $authMessage = 'Если указанный Email зарегистрирован в магазине, мы отправили на него ссылку для сброса пароля (действительна 30 минут).';
                    }
                } else {
                    $authMessage = 'Если указанный Email зарегистрирован в магазине, мы отправили на него ссылку для сброса пароля (действительна 30 минут).';
                }
            }
        }
    }

    // Установка нового пароля покупателя по токену (v5.8.3)
    if (isset($_POST['customer_reset_confirm'])) {
        $tok = trim($_POST['reset_token'] ?? '');
        $p1  = (string)($_POST['new_password'] ?? '');
        $p2  = (string)($_POST['new_password_confirm'] ?? '');
        if ($p1 !== $p2) {
            $authError = 'Введённые пароли не совпадают.';
        } else {
            $done = alicmsCompletePasswordReset($pdo, $tok, $p1, 'customer');
            if (!empty($done['ok'])) {
                $_SESSION['cust_login_attempts'] = 0;
                $authMessage = 'Пароль успешно обновлён! Теперь вы можете войти в личный кабинет с новым паролем.';
            } else {
                $authError = $done['error'] ?? 'Ошибка сброса пароля.';
            }
        }
    }

    // Смена пароля авторизованным покупателем в личном кабинете (v5.8.3)
    if (isset($_POST['customer_change_password']) && !empty($_SESSION['customer_user']['id'])) {
        $curPass = (string)($_POST['current_password'] ?? '');
        $newPass = (string)($_POST['new_password'] ?? '');
        $cnfPass = (string)($_POST['confirm_password'] ?? '');
        if (strlen($newPass) < 6 || $newPass !== $cnfPass) {
            $authError = 'Новый пароль должен содержать минимум 6 символов и совпадать с подтверждением.';
        } else {
            $stCur = $pdo->prepare("SELECT password_hash FROM users WHERE id = ? LIMIT 1");
            $stCur->execute([(int)$_SESSION['customer_user']['id']]);
            $curHash = (string)$stCur->fetchColumn();
            if ($curHash === '' || !password_verify($curPass, $curHash)) {
                $authError = 'Текущий пароль указан неверно.';
            } else {
                $updHash = password_hash($newPass, PASSWORD_DEFAULT);
                $pdo->prepare("UPDATE users SET password_hash = ? WHERE id = ?")->execute([$updHash, (int)$_SESSION['customer_user']['id']]);
                session_regenerate_id(true);
                $authMessage = 'Пароль вашего аккаунта успешно изменён!';
            }
        }
    }

    // Добавление отзыва с рейтингом к товару + пересчёт общего рейтинга товара
    if (isset($_POST['submit_review'])) {
        $revPid = (int)($_POST['product_id'] ?? 0);
        $revAuthor = trim($_POST['author_name'] ?? ($_SESSION['customer_user']['name'] ?? 'Покупатель'));
        $revRating = max(1, min(5, (int)($_POST['rating'] ?? 5)));
        $revComment = trim($_POST['comment'] ?? '');
        if ($revPid > 0 && $revAuthor !== '' && $revComment !== '') {
            $pdo->prepare("INSERT INTO product_reviews (product_id, author_name, rating, comment) VALUES (?, ?, ?, ?)")
                ->execute([$revPid, $revAuthor, $revRating, $revComment]);

            $statStmt = $pdo->prepare("SELECT COUNT(*) AS cnt, AVG(rating) AS avg_r FROM product_reviews WHERE product_id = ?");
            $statStmt->execute([$revPid]);
            $st = $statStmt->fetch(PDO::FETCH_ASSOC);
            $newCnt = (int)$st['cnt'];
            $newAvg = round((float)$st['avg_r'], 2);

            $pdo->prepare("UPDATE products SET rating = ?, reviews_count = ? WHERE id = ?")
                ->execute([$newAvg, $newCnt, $revPid]);
            $reviewNotice = t('Спасибо! Ваш отзыв опубликован и рейтинг товара обновлён.');
        }
    }

    // Оформление заказа
    if (isset($_POST['place_order']) && !empty($_SESSION['cart'])) {
        $custName = trim($_POST['customer_name'] ?? '');
        $custPhone = trim($_POST['customer_phone'] ?? '');
        $custAddr = trim($_POST['delivery_address'] ?? '');
        $payMethod = trim($_POST['payment_method'] ?? 'cod');
        $custUserId = $_SESSION['customer_user']['id'] ?? null;

        if ($custName !== '' && $custPhone !== '' && $custAddr !== '') {
            $pdo->beginTransaction();
            try {
                $ids = array_keys($_SESSION['cart']);
                $in = implode(',', array_fill(0, count($ids), '?'));
                $pStmt = $pdo->prepare("SELECT * FROM products WHERE id IN ($in) FOR UPDATE");
                $pStmt->execute($ids);
                $orderItems = [];
                $total = 0.0;
                $updStockStmt = $pdo->prepare("UPDATE products SET stock_qty = GREATEST(0, stock_qty - ?), sold_count = sold_count + ? WHERE id = ?");

                foreach ($pStmt->fetchAll(PDO::FETCH_ASSOC) as $pr) {
                    $avail = (int)$pr['stock_qty'];
                    if ($avail <= 0) continue;
                    $qty = min($avail, (int)$_SESSION['cart'][$pr['id']]);
                    if ($qty <= 0) continue;

                    $lineTotal = (float)$pr['price'] * $qty;
                    $total += $lineTotal;
                    $orderItems[] = [
                        'id' => $pr['id'],
                        'title' => t($pr['title'], $CURRENT_LANG, $pdo),
                        'price' => (float)$pr['price'],
                        'qty' => $qty
                    ];
                    $updStockStmt->execute([$qty, $qty, $pr['id']]);
                }

                if (!empty($orderItems)) {
                    $isInstantPaid = in_array($payMethod, ['tbc', 'bog', 'online'], true);
                    $payStatus = $isInstantPaid ? 'paid' : 'pending';
                    $paidAmount = $isInstantPaid ? $total : 0.00;

                    $ordStmt = $pdo->prepare("INSERT INTO orders (user_id, customer_name, customer_phone, delivery_address, payment_method, payment_status, total_amount, paid_amount, items_json, stock_deducted) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)");
                    $ordStmt->execute([$custUserId, $custName, $custPhone, $custAddr, $payMethod, $payStatus, $total, $paidAmount, json_encode($orderItems, JSON_UNESCAPED_UNICODE)]);
                    $orderId = (int)$pdo->lastInsertId();
                    $pdo->commit();
                    $_SESSION['cart'] = [];
                    $orderSuccess = ['id' => $orderId, 'method' => $payMethod, 'total' => $total];
                } else {
                    $pdo->rollBack();
                }
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
            }
        }
    }
}

$cartCount = array_sum($_SESSION['cart']);
$customerUser = $_SESSION['customer_user'] ?? null;

// Все страницы и выбранные пункты меню шапки
$allPages = $pdo->query("SELECT * FROM pages ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
$menuPageIdsRaw = trim($settings['header_menu_page_ids'] ?? '');
$menuPageIds = array_filter(array_map('intval', explode(',', $menuPageIdsRaw)));
$headerMenuPages = [];
if (!empty($menuPageIds)) {
    foreach ($menuPageIds as $mpId) {
        foreach ($allPages as $ap) {
            if ((int)$ap['id'] === $mpId) {
                $headerMenuPages[] = $ap;
            }
        }
    }
}
if (empty($headerMenuPages)) {
    $headerMenuPages = array_filter($allPages, fn($p) => (int)$p['show_in_menu'] === 1);
}

$currentSlug = trim($_GET['slug'] ?? 'home');
$viewMode = $_GET['view'] ?? 'page';
$productIdView = (int)($_GET['product'] ?? 0);
if ($productIdView > 0) {
    $viewMode = 'product';
}

$pageStmt = $pdo->prepare("SELECT * FROM pages WHERE slug = ? LIMIT 1");
$pageStmt->execute([$currentSlug]);
$currentPage = $pageStmt->fetch(PDO::FETCH_ASSOC);
if (!$currentPage) {
    $currentPage = $allPages[0] ?? ['id' => 1, 'slug' => 'home', 'title_ru' => 'Главная'];
}

$blocksStmt = $pdo->prepare("SELECT * FROM page_blocks WHERE page_id = ? AND is_active = 1 ORDER BY sort_order ASC, id ASC");
$blocksStmt->execute([$currentPage['id']]);
$pageBlocks = $blocksStmt->fetchAll(PDO::FETCH_ASSOC);

// Блоки конструктора Шапки и Подвала
$headerBlocks = $pdo->query("SELECT * FROM layout_blocks WHERE area = 'header' AND is_active = 1 ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
$footerBlocks = $pdo->query("SELECT * FROM layout_blocks WHERE area = 'footer' AND is_active = 1 ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);

$categories = $pdo->query("
    SELECT c.*, COUNT(p.id) AS prod_count
    FROM categories c
    LEFT JOIN products p ON p.category_id = c.id AND p.status = 'active'
    GROUP BY c.id
    ORDER BY c.sort_order ASC
")->fetchAll(PDO::FETCH_ASSOC);

$selectedCat = (int)($_GET['cat'] ?? 0);
$searchQ = trim($_GET['q'] ?? '');
$sortBy = $_GET['sort'] ?? 'popular';
$allowedSorts = ['popular', 'newest', 'price_asc', 'price_desc', 'rating', 'discount'];
if (!in_array($sortBy, $allowedSorts, true)) {
    $sortBy = 'popular';
}

$searchShape = $settings['search_bar_shape'] ?? 'rect';
$searchShapeClass = ($searchShape === 'pill') ? 'rounded-pill' : 'rounded-2';

$pageNum = max(1, (int)($_GET['page'] ?? 1));
$perPage = 24;

switch ($sortBy) {
    case 'newest':
        $orderBySql = 'id DESC';
        break;
    case 'price_asc':
        $orderBySql = 'price ASC, id ASC';
        break;
    case 'price_desc':
        $orderBySql = 'price DESC, id ASC';
        break;
    case 'rating':
        $orderBySql = 'rating DESC, reviews_count DESC, id ASC';
        break;
    case 'discount':
        $orderBySql = 'CASE WHEN old_price IS NOT NULL AND old_price > price THEN (old_price - price) / old_price ELSE 0 END DESC, id ASC';
        break;
    default:
        $orderBySql = 'sold_count DESC, rating DESC, id ASC';
        break;
}

$titleCol = in_array($CURRENT_LANG, ['ru', 'en', 'ka', 'uk'], true) ? ('title_' . $CURRENT_LANG) : 'title_ru';
$where = ["status = 'active'"];
$params = [];
if ($selectedCat > 0) {
    $where[] = "category_id = ?";
    $params[] = $selectedCat;
}
if ($searchQ !== '') {
    $where[] = "({$titleCol} LIKE ? OR title LIKE ?)";
    $likeQ = '%' . $searchQ . '%';
    $params[] = $likeQ;
    $params[] = $likeQ;
}
$whereSql = implode(' AND ', $where);

$cntStmt = $pdo->prepare("SELECT COUNT(*) FROM products WHERE {$whereSql}");
$cntStmt->execute($params);
$totalItems = (int)$cntStmt->fetchColumn();
$totalPages = max(1, (int)ceil($totalItems / $perPage));
if ($pageNum > $totalPages) {
    $pageNum = $totalPages;
}
$offset = ($pageNum - 1) * $perPage;

$sql = "SELECT *, COALESCE(NULLIF({$titleCol}, ''), title) AS display_title
        FROM products
        WHERE {$whereSql}
        ORDER BY {$orderBySql}
        LIMIT {$perPage} OFFSET {$offset}";
$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$products = $stmt->fetchAll(PDO::FETCH_ASSOC);

$socialLinks = json_decode($settings['social_links_json'] ?? '[]', true) ?: [];
$headerTopbarText = $settings['header_topbar_' . $CURRENT_LANG] ?? ($settings['header_topbar_ru'] ?? '');
$headerLogoUrl = trim($settings['header_logo_url'] ?? '');
$headerLogoH = max(24, min(110, (int)($settings['header_logo_height'] ?? 42)));
$footerLogoUrl = trim($settings['footer_logo_url'] ?? '') ?: $headerLogoUrl;
$footerLogoH = max(24, min(120, (int)($settings['footer_logo_height'] ?? 44)));
$siteTitle = trim($settings['site_name'] ?? 'AliCMS');

function renderStars(float $rating): string {
    $full = (int)round($rating);
    $out = '<span class="text-warning">';
    for ($i = 1; $i <= 5; $i++) {
        $out .= $i <= $full ? '<i class="bi bi-star-fill"></i>' : '<i class="bi bi-star"></i>';
    }
    $out .= '</span>';
    return $out;
}
?>
<!doctype html>
<html lang="<?= htmlspecialchars($CURRENT_LANG) ?>">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?= htmlspecialchars($siteTitle) ?> — <?= htmlspecialchars(tField($currentPage, 'title', $CURRENT_LANG, $pdo)) ?></title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
  <style>
    :root {
      --ali-primary: <?= $theme['primary'] ?>;
      --ali-secondary: <?= $theme['secondary'] ?>;
      --ali-accent: <?= $theme['accent'] ?>;
      --ali-bg: <?= $theme['bg'] ?>;
      --ali-surface: <?= $theme['surface'] ?>;
      --ali-topbar: <?= $theme['topbar'] ?>;
      --ali-text: <?= $theme['text'] ?>;
      --ali-hero-grad: <?= $theme['hero_grad'] ?>;
      --ali-container-max: <?= htmlspecialchars($defaultWidth) ?>;
      --ali-header-max: <?= htmlspecialchars($resolvedHeaderWidth) ?>;
      --ali-footer-max: <?= htmlspecialchars($resolvedFooterWidth) ?>;
      --ali-grid-cols: <?= $defaultCols ?>;
      --ali-header-min-h: <?= $headerHeightPx ?>px;
    }
    body { background: var(--ali-bg); font-family: 'Inter', system-ui, sans-serif; color: var(--ali-text); }
    .ali-topbar { background: var(--ali-topbar); color: #fff; font-size: 12px; }
    .ali-header { background: var(--ali-surface); border-bottom: 1px solid rgba(128,128,128,.15); position: sticky; top: 0; z-index: 1030; min-height: var(--ali-header-min-h); display: flex; flex-direction: column; justify-content: center; }
    .ali-logo { font-weight: 900; font-size: 26px; color: var(--ali-primary); text-decoration: none; letter-spacing: -1px; }
    .ali-logo span { color: var(--ali-secondary); }
    .btn-theme { background: var(--ali-primary); border-color: var(--ali-primary); color: #fff; }
    .btn-theme:hover { background: var(--ali-secondary); border-color: var(--ali-secondary); color: #fff; }
    .ali-dynamic-container { width: 100%; max-width: var(--ali-container-max); margin: 0 auto; padding: 0 16px; transition: max-width .25s; }
    .ali-dynamic-container.is-full-width { max-width: 100% !important; padding: 0 24px; }
    .ali-header-container { width: 100%; max-width: var(--ali-header-max); margin: 0 auto; padding: 0 16px; transition: max-width .25s; }
    .ali-header-container.is-full-width { max-width: 100% !important; padding: 0 24px; }
    .ali-header-single-row {
      display: flex;
      flex-direction: row;
      flex-wrap: nowrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      width: 100%;
    }
    .ali-header-slot {
      display: flex;
      align-items: center;
      min-width: 0;
      box-sizing: border-box;
    }
    .ali-header-slot.is-auto-vertical {
      min-height: var(--ali-header-slot-h, 54px);
    }
    .ali-header-slot > * {
      width: 100%;
    }
    .ali-header-slot[data-btype="logo"] > *,
    .ali-header-slot[data-btype="user_cart"] > *,
    .ali-header-slot[data-btype="socials"] > *,
    .ali-header-slot[data-btype="lang_theme"] > * {
      width: auto;
    }
    .ali-header-slot[data-btype="search_bar"] {
      flex-shrink: 1;
    }
    @media (max-width: 991.98px) {
      .ali-header-single-row {
        flex-wrap: wrap;
        gap: 8px;
      }
      .ali-header-slot {
        flex: 1 1 auto !important;
        min-height: auto !important;
      }
      .ali-header-slot[data-btype="search_bar"] {
        flex: 1 1 100% !important;
        order: 10;
      }
    }
    .ali-footer-container { width: 100%; max-width: var(--ali-footer-max); margin: 0 auto; padding: 0 16px; transition: max-width .25s; }
    .ali-footer-container.is-full-width { max-width: 100% !important; padding: 0 24px; }
    .ali-lang-btn-xs { padding: 2px 7px; font-size: 11px; line-height: 1.3; }
    .ali-lang-btn-sm { padding: 4px 10px; font-size: 12.5px; line-height: 1.4; }
    .ali-lang-btn-md { padding: 6px 14px; font-size: 14px; line-height: 1.5; }
    .ali-lang-btn-lg { padding: 8px 18px; font-size: 16px; line-height: 1.5; }
    .ali-lang-btn-xl { padding: 11px 24px; font-size: 18px; line-height: 1.5; }
    .ali-surface { background: var(--ali-surface); color: var(--ali-text); border-radius: 14px; }
    .ali-cat-list { max-height: 620px; overflow-y: auto; }
    .ali-cat-item { padding: 7px 10px; border-radius: 8px; text-decoration: none; color: var(--ali-text); font-size: 13px; display: flex; align-items: center; justify-content: space-between; gap: 8px; transition: .15s; }
    .ali-cat-item:hover, .ali-cat-item.active { background: rgba(255, 71, 71, 0.1); color: var(--ali-primary); font-weight: 600; }

    .cat-slider-track { display: flex; gap: 14px; overflow-x: auto; scroll-behavior: smooth; padding-bottom: 8px; }
    .cat-slider-track::-webkit-scrollbar { height: 6px; }
    .cat-slider-track::-webkit-scrollbar-thumb { background: rgba(128,128,128,.3); border-radius: 4px; }
    .cat-slide-card { flex: 0 0 155px; background: var(--ali-surface); border: 1px solid rgba(128,128,128,.15); border-radius: 14px; overflow: hidden; text-decoration: none; color: var(--ali-text); transition: .2s; }
    .cat-slide-card:hover { transform: translateY(-4px); border-color: var(--ali-primary); box-shadow: 0 8px 20px rgba(0,0,0,.08); }
    .cat-slide-img { width: 100%; height: 105px; object-fit: cover; }

    .ali-product-grid-custom { display: grid; grid-template-columns: repeat(var(--ali-grid-cols, 4), minmax(0, 1fr)); gap: 16px; }
    .ali-product-grid-custom.cols-0 { display: none !important; }
    @media (max-width: 1199.98px) { .ali-product-grid-custom { grid-template-columns: repeat(min(var(--ali-grid-cols, 4), 4), minmax(0, 1fr)); } }
    @media (max-width: 767.98px) { .ali-product-grid-custom { grid-template-columns: repeat(min(var(--ali-grid-cols, 4), 2), minmax(0, 1fr)); } }
    .ali-product-card { background: var(--ali-surface); color: var(--ali-text); border-radius: 12px; overflow: hidden; border: 1px solid rgba(128,128,128,.14); height: 100%; display: flex; flex-direction: column; transition: .2s; }
    .ali-product-card:hover { transform: translateY(-3px); box-shadow: 0 10px 24px rgba(0,0,0,.12); border-color: var(--ali-primary); }
    .ali-product-link { text-decoration: none; color: inherit; display: block; }
    .ali-product-link:hover .ali-prod-title { color: var(--ali-primary); }
    .ali-product-img-wrap { position: relative; padding-top: 100%; background: #fafafa; }
    .ali-product-img-wrap img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; }
    .ali-discount-badge { position: absolute; top: 10px; left: 10px; background: var(--ali-primary); color: #fff; font-weight: 700; font-size: 12px; padding: 2px 8px; border-radius: 6px; }
    .ali-rating-pill { position: absolute; bottom: 8px; right: 8px; background: rgba(0,0,0,.75); color: #ffd000; font-weight: 700; font-size: 12px; padding: 2px 8px; border-radius: 20px; }
  </style>
</head>
<body>

<?php if (($settings['header_topbar_enabled'] ?? '1') === '1'): ?>
<div class="ali-topbar py-1">
  <div class="ali-dynamic-container <?= $defaultWidth === '100%' ? 'is-full-width' : '' ?> d-flex flex-wrap justify-content-between align-items-center gap-2">
    <div class="d-flex flex-wrap align-items-center gap-3">
      <span><?= htmlspecialchars($headerTopbarText) ?></span>
      <?php if (!empty($settings['header_phone'])): ?>
        <a href="tel:<?= htmlspecialchars(preg_replace('/[^0-9+]/', '', $settings['header_phone'])) ?>" class="text-warning text-decoration-none fw-semibold">
          <i class="bi bi-telephone-fill"></i> <?= htmlspecialchars($settings['header_phone']) ?>
        </a>
      <?php endif; ?>
    </div>
    <div class="d-flex flex-wrap align-items-center gap-3">
      <!-- Переключатель региона и валюты цен (по умолчанию Грузия — ₾ GEL) -->
      <div class="d-flex align-items-center gap-1">
        <span class="opacity-75"><i class="bi bi-geo-alt-fill text-warning"></i></span>
        <select class="form-select form-select-sm py-0 bg-dark text-white border-secondary" style="width:auto;font-size:11px;"
                aria-label="<?= t('Валюта / Регион') ?>"
                onchange="location.href='?slug=<?= urlencode($currentSlug) ?>&view=<?= urlencode($viewMode) ?><?= $productIdView ? '&product='.$productIdView : '' ?>&cat=<?= $selectedCat ?>&sort=<?= urlencode($sortBy) ?><?= $searchQ !== '' ? '&q='.urlencode($searchQ) : '' ?>&currency='+this.value">
          <?php foreach ($ALL_CURRENCIES as $cCode => $cMeta): ?>
            <option value="<?= htmlspecialchars($cCode) ?>" <?= $ACTIVE_CURRENCY['code'] === $cCode ? 'selected' : '' ?>>
              <?= htmlspecialchars(t($cMeta['region'])) ?> — <?= htmlspecialchars($cMeta['symbol']) ?> <?= htmlspecialchars($cCode) ?>
            </option>
          <?php endforeach; ?>
        </select>
      </div>
      <!-- Переключатель цветовых тем -->
      <div class="d-flex align-items-center gap-1">
        <span class="opacity-75"><i class="bi bi-palette-fill"></i></span>
        <select class="form-select form-select-sm py-0 bg-dark text-white border-secondary" style="width:auto;font-size:11px;" onchange="location.href='?slug=<?= urlencode($currentSlug) ?>&theme='+this.value">
          <?php foreach ($themes as $tKey => $tData): ?>
            <option value="<?= $tKey ?>" <?= $activeThemeKey === $tKey ? 'selected' : '' ?>><?= htmlspecialchars($tData['name']) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
    </div>
  </div>
</div>
<?php endif; ?>

<?php
  // Активные языки из настроек конструктора шапки
  $enabledLangCodes = array_values(array_intersect(
      $SUPPORTED_LANGS,
      array_filter(array_map('trim', explode(',', $settings['header_lang_codes'] ?? 'ru,en,ka,uk')))
  ));
  if (empty($enabledLangCodes)) {
      $enabledLangCodes = ['ru'];
  }
  if (!in_array($CURRENT_LANG, $enabledLangCodes, true)) {
      $CURRENT_LANG = $enabledLangCodes[0];
      $_SESSION['lang'] = $CURRENT_LANG;
  }
  $langStyle = $settings['header_lang_style'] ?? 'buttons'; // buttons | pills | dropdown
  $langAlign = $settings['header_lang_align'] ?? 'end';     // start | center | end
  $langShowFlag = ($settings['header_lang_show_flag'] ?? '1') === '1';
  $langBtnSize = $settings['header_lang_btn_size'] ?? 'sm';
  $langSizeMap = [
      'xs' => 'ali-lang-btn-xs',
      'md' => 'ali-lang-btn-md',
      'lg' => 'ali-lang-btn-lg',
      'xl' => 'ali-lang-btn-xl',
  ];
  $langSizeCls = $langSizeMap[$langBtnSize] ?? 'ali-lang-btn-sm';

  // Если в БД ещё нет блока lang_theme в шапке (при обновлении со старой версии), автоматически добавляем его один раз
  $hasLangHeaderBlock = false;
  foreach ($headerBlocks as $chkHb) {
      if ($chkHb['block_type'] === 'lang_theme') {
          $hasLangHeaderBlock = true;
          break;
      }
  }
  if (!$hasLangHeaderBlock) {
      $chkDbLang = (int)$pdo->query("SELECT COUNT(*) FROM layout_blocks WHERE area = 'header' AND block_type = 'lang_theme'")->fetchColumn();
      if ($chkDbLang === 0) {
          $pdo->exec("INSERT INTO layout_blocks (area, block_type, col_width, title_ru, title_en, title_ka, title_uk, sort_order, is_active) VALUES ('header', 'lang_theme', 2, 'Выбор языка', 'Language Switcher', 'ენის არჩევა', 'Вибір мови', 5, 1)");
          $headerBlocks = $pdo->query("SELECT * FROM layout_blocks WHERE area = 'header' AND is_active = 1 ORDER BY sort_order ASC, id ASC")->fetchAll(PDO::FETCH_ASSOC);
      }
  }
?>
<?php
  $headerTargetCols   = max(0, min(8, (int)($settings['header_cols_count'] ?? 0)));
  $headerAutoVertical = ($settings['header_auto_vertical'] ?? '1') === '1';
  $singleRowHeader    = alicmsBuildSingleRowHeader($headerBlocks, $headerTargetCols, $headerHeightPx);
  $adaptedHeaderBlocks = $singleRowHeader['blocks'];
  $headerSlotH        = (int)$singleRowHeader['slot_h'];
  $headerFontScale    = (float)$singleRowHeader['font_scale'];
  $autoLogoH          = $headerAutoVertical
      ? max(24, min($headerLogoH, (int)round($headerSlotH * 0.78)))
      : $headerLogoH;
?>
<!-- ШАПКА САЙТА: ВСЕ БЛОКИ В ОДНУ ГОРИЗОНТАЛЬНУЮ СТРОКУ С АВТОМАТИЧЕСКОЙ ВЕРТИКАЛЬНОЙ СИММЕТРИЕЙ -->
<header class="ali-header py-2 shadow-sm" style="--ali-header-slot-h: <?= $headerSlotH ?>px; <?= $headerFontScale < 1.0 ? 'font-size:' . round($headerFontScale * 100) . '%;' : '' ?>">
  <div class="ali-header-container <?= $resolvedHeaderWidth === '100%' ? 'is-full-width' : '' ?>">
    <div class="ali-header-single-row">
      <?php
        foreach ($adaptedHeaderBlocks as $hb):
          $bType = $hb['block_type'];
          $flexGrow = in_array($bType, ['search_bar', 'nav_menu', 'custom_text'], true)
              ? max(1, (float)$hb['_flex_grow'])
              : 0;
          $flexShrink = ($bType === 'search_bar') ? 1 : 0;
          if (in_array($bType, ['user_cart', 'socials', 'lang_theme'], true)) {
              $justifySlot = 'justify-content-end';
          } elseif ($bType === 'custom_text') {
              $justifySlot = 'justify-content-center';
          } else {
              $justifySlot = 'justify-content-start';
          }
      ?>
        <div class="ali-header-slot <?= $headerAutoVertical ? 'is-auto-vertical' : '' ?> <?= $justifySlot ?>"
             data-btype="<?= htmlspecialchars($bType) ?>"
             style="flex: <?= $flexGrow ?> <?= $flexShrink ?> auto;">
          <?php if ($hb['block_type'] === 'logo'): ?>
            <a href="index.php" class="ali-logo d-inline-flex align-items-center gap-2">
              <?php if ($headerLogoUrl !== ''): ?>
                <img src="<?= htmlspecialchars($headerLogoUrl) ?>" alt="<?= htmlspecialchars($siteTitle) ?>" style="height:<?= $autoLogoH ?>px; width:auto; object-fit:contain;">
              <?php else: ?>
                <?= htmlspecialchars(mb_substr($siteTitle, 0, 3)) ?><span><?= htmlspecialchars(mb_substr($siteTitle, 3)) ?></span>
              <?php endif; ?>
            </a>

          <?php elseif ($hb['block_type'] === 'search_bar'): ?>
            <form method="get" action="index.php" class="input-group border border-2 <?= $searchShapeClass ?> overflow-hidden" style="border-color: var(--ali-primary) !important;">
              <input type="hidden" name="cat" value="<?= $selectedCat ?>">
              <input type="hidden" name="sort" value="<?= htmlspecialchars($sortBy) ?>">
              <input name="q" type="text" class="form-control border-0 shadow-none <?= $searchShape === 'rect' ? 'rounded-0' : '' ?>" value="<?= htmlspecialchars($searchQ) ?>" placeholder="<?= t('Искать товары, бренды, категории...') ?>">
              <button class="btn btn-theme px-4 fw-bold <?= $searchShape === 'rect' ? 'rounded-0' : '' ?>"><i class="bi bi-search"></i></button>
            </form>

          <?php elseif ($hb['block_type'] === 'user_cart'): ?>
            <div class="d-flex justify-content-end align-items-center gap-2 flex-nowrap">
              <a href="?view=cart" class="btn btn-light rounded-pill border">
                <i class="bi bi-cart3"></i> <?= t('Корзина') ?> <span class="badge btn-theme"><?= $cartCount ?></span>
              </a>
              <?php if ($customerUser): ?>
                <a href="?view=account" class="btn btn-theme rounded-pill fw-semibold">
                  <i class="bi bi-person-check-fill"></i> <?= htmlspecialchars($customerUser['name']) ?>
                </a>
              <?php else: ?>
                <a href="?view=account" class="btn btn-outline-dark rounded-pill fw-semibold">
                  <i class="bi bi-person-plus-fill"></i> <?= t('Вход / Регистрация') ?>
                </a>
              <?php endif; ?>
            </div>

          <?php elseif ($hb['block_type'] === 'nav_menu'): ?>
            <nav class="d-flex flex-nowrap align-items-center gap-1 overflow-auto">
              <?php foreach ($headerMenuPages as $mp): ?>
                <a href="?slug=<?= urlencode($mp['slug']) ?>" class="btn btn-sm rounded-pill <?= ($viewMode === 'page' && $currentSlug === $mp['slug']) ? 'btn-theme fw-bold' : 'btn-light border' ?>">
                  <?= htmlspecialchars(tField($mp, 'title', $CURRENT_LANG, $pdo)) ?>
                </a>
              <?php endforeach; ?>
            </nav>

          <?php elseif ($hb['block_type'] === 'socials'): ?>
            <?php if (($settings['header_show_socials'] ?? '1') === '1' && !empty($socialLinks)): ?>
              <div class="d-flex justify-content-end align-items-center gap-2">
                <?php foreach ($socialLinks as $soc): ?>
                  <a href="<?= htmlspecialchars($soc['url']) ?>" target="_blank" rel="noopener" title="<?= htmlspecialchars($soc['name']) ?>"
                     class="d-inline-flex align-items-center justify-content-center rounded-circle text-white text-decoration-none"
                     style="width:28px;height:28px;font-size:13px;background:<?= htmlspecialchars($soc['color'] ?? '#333') ?>;">
                    <i class="bi <?= htmlspecialchars($soc['icon']) ?>"></i>
                  </a>
                <?php endforeach; ?>
              </div>
            <?php endif; ?>

          <?php elseif ($hb['block_type'] === 'lang_theme'): ?>
            <?php
              if ($langAlign === 'start') {
                  $alignClass = 'justify-content-start';
              } elseif ($langAlign === 'center') {
                  $alignClass = 'justify-content-center';
              } else {
                  $alignClass = 'justify-content-lg-end justify-content-start';
              }
              $baseLangUrl = '?slug=' . urlencode($currentSlug)
                           . '&view=' . urlencode($viewMode)
                           . ($productIdView ? '&product=' . $productIdView : '')
                           . '&cat=' . $selectedCat
                           . '&sort=' . urlencode($sortBy)
                           . ($searchQ !== '' ? '&q=' . urlencode($searchQ) : '');
            ?>
            <div class="d-flex <?= $alignClass ?> align-items-center gap-1 flex-wrap">
              <?php if ($langStyle === 'dropdown'): ?>
                <div class="dropdown position-relative" style="z-index: 1060;">
                  <button class="btn <?= $langSizeCls ?> btn-outline-secondary dropdown-toggle fw-semibold" type="button" data-bs-toggle="dropdown" data-bs-auto-close="true" aria-expanded="false">
                    <?= $langShowFlag ? ($ALL_LANG_META[$CURRENT_LANG]['flag'] . ' ') : '' ?><?= $ALL_LANG_META[$CURRENT_LANG]['code'] ?>
                  </button>
                  <ul class="dropdown-menu dropdown-menu-end shadow" style="z-index: 1065; min-width: 170px;">
                    <?php foreach ($enabledLangCodes as $code):
                      $meta = $ALL_LANG_META[$code];
                    ?>
                      <li>
                        <a class="dropdown-item d-flex align-items-center justify-content-between gap-2 <?= $CURRENT_LANG === $code ? 'active fw-bold' : '' ?>"
                           href="<?= $baseLangUrl ?>&lang=<?= $code ?>">
                          <span><?= $langShowFlag ? ($meta['flag'] . ' ') : '' ?><?= htmlspecialchars($meta['name']) ?></span>
                          <small class="opacity-75"><?= $meta['code'] ?></small>
                        </a>
                      </li>
                    <?php endforeach; ?>
                  </ul>
                </div>
              <?php else:
                $pillCls = ($langStyle === 'pills') ? 'rounded-pill' : '';
              ?>
                <?php foreach ($enabledLangCodes as $code):
                  $meta = $ALL_LANG_META[$code];
                ?>
                  <a href="<?= $baseLangUrl ?>&lang=<?= $code ?>"
                     title="<?= htmlspecialchars($meta['name']) ?>"
                     class="btn <?= $langSizeCls ?> <?= $pillCls ?> <?= $CURRENT_LANG === $code ? 'btn-theme fw-bold' : 'btn-outline-secondary' ?>">
                    <?= $langShowFlag ? ($meta['flag'] . ' ') : '' ?><?= $meta['code'] ?>
                  </a>
                <?php endforeach; ?>
              <?php endif; ?>
            </div>

          <?php elseif ($hb['block_type'] === 'custom_text'): ?>
            <div class="small fw-semibold"><?= htmlspecialchars(tField($hb, 'content', $CURRENT_LANG, $pdo) ?: tField($hb, 'title', $CURRENT_LANG, $pdo)) ?></div>
          <?php endif; ?>
        </div>
      <?php endforeach; ?>
    </div>
  </div>
</header>

<main class="ali-dynamic-container <?= $defaultWidth === '100%' ? 'is-full-width' : '' ?> py-4">

<?php if ($viewMode === 'product' && $productIdView > 0):
  // ПОЛНАЯ КАРТОЧКА ТОВАРА ПО КЛИКУ + ОТЗЫВЫ И УКАЗАТЕЛЬ РЕЙТИНГА ДЛЯ КАЖДОГО ОТЗЫВА
  $pOneStmt = $pdo->prepare("SELECT p.*, c.title_ru AS cat_ru, c.title_en AS cat_en, c.title_ka AS cat_ka, c.title_uk AS cat_uk FROM products p LEFT JOIN categories c ON c.id = p.category_id WHERE p.id = ? LIMIT 1");
  $pOneStmt->execute([$productIdView]);
  $prodDetail = $pOneStmt->fetch(PDO::FETCH_ASSOC);
?>
  <?php if ($prodDetail):
    $revListStmt = $pdo->prepare("SELECT * FROM product_reviews WHERE product_id = ? ORDER BY id DESC");
    $revListStmt->execute([$productIdView]);
    $reviewsList = $revListStmt->fetchAll(PDO::FETCH_ASSOC);
    $disc = ($prodDetail['old_price'] && $prodDetail['old_price'] > $prodDetail['price'])
          ? round((1 - $prodDetail['price'] / $prodDetail['old_price']) * 100) : 0;
    $descKey = 'description_' . $CURRENT_LANG;
    $prodDesc = !empty($prodDetail[$descKey]) ? $prodDetail[$descKey] : ($prodDetail['description_ru'] ?? '');
  ?>
    <div class="mb-3">
      <a href="index.php" class="btn btn-sm btn-outline-secondary rounded-pill"><i class="bi bi-arrow-left"></i> <?= t('Вернуться на витрину магазина') ?></a>
    </div>

    <?php if ($reviewNotice): ?>
      <div class="alert alert-success rounded-4"><?= htmlspecialchars($reviewNotice) ?></div>
    <?php endif; ?>

    <div class="ali-surface p-4 p-md-5 shadow-sm mb-4">
      <div class="row g-4 align-items-start">
        <div class="col-md-5">
          <div class="position-relative rounded-4 overflow-hidden border bg-white">
            <img src="<?= htmlspecialchars($prodDetail['image_url']) ?>" class="w-100" style="aspect-ratio:1/1;object-fit:cover;" alt="">
            <?php if ($disc > 0): ?><span class="ali-discount-badge fs-6">-<?= $disc ?>%</span><?php endif; ?>
          </div>
        </div>
        <div class="col-md-7">
          <span class="badge bg-light text-dark border mb-2"><?= htmlspecialchars(tField($prodDetail, 'cat', $CURRENT_LANG, $pdo)) ?></span>
          <h2 class="fw-bold mb-2"><?= htmlspecialchars(t($prodDetail['title'], $CURRENT_LANG, $pdo)) ?></h2>

          <!-- Общий рейтинг товара -->
          <div class="d-flex flex-wrap align-items-center gap-3 mb-3 pb-3 border-bottom">
            <div class="fs-5">
              <?= renderStars((float)$prodDetail['rating']) ?>
              <strong class="ms-1"><?= number_format((float)$prodDetail['rating'], 2) ?></strong> / 5.00
            </div>
            <span class="text-muted small">(<?= (int)$prodDetail['reviews_count'] ?> <?= t('Отзывы покупателей') ?>)</span>
            <span class="badge bg-success-subtle text-success"><?= t('Продано') ?>: <?= (int)$prodDetail['sold_count'] ?></span>
            <?php if ((int)$prodDetail['stock_qty'] > 0): ?>
              <span class="badge bg-primary-subtle text-primary"><?= t('В наличии') ?>: <?= (int)$prodDetail['stock_qty'] ?> шт.</span>
            <?php else: ?>
              <span class="badge bg-danger-subtle text-danger"><?= t('Нет в наличии') ?></span>
            <?php endif; ?>
          </div>

          <div class="mb-4 p-3 rounded-4 bg-light border">
            <div class="d-flex flex-wrap align-items-center justify-content-between gap-2">
              <div>
                <span class="fw-black display-6" style="color:var(--ali-primary)"><?= alicmsFormatPrice((float)$prodDetail['price'], $ACTIVE_CURRENCY) ?></span>
                <?php if ($prodDetail['old_price']): ?>
                  <span class="text-muted text-decoration-line-through fs-4 ms-2"><?= alicmsFormatPrice((float)$prodDetail['old_price'], $ACTIVE_CURRENCY) ?></span>
                <?php endif; ?>
                <?php if ($ACTIVE_CURRENCY['code'] !== 'GEL'): ?>
                  <div class="small text-muted mt-1">
                    <?= t('Цена в GEL') ?>: <strong><?= number_format((float)$prodDetail['price'], 2, '.', ' ') ?> ₾ (GEL)</strong>
                  </div>
                <?php endif; ?>
              </div>
              <div class="d-flex flex-column align-items-end">
                <label class="small text-muted fw-semibold mb-1"><i class="bi bi-geo-alt-fill text-danger"></i> <?= t('Валюта / Регион') ?></label>
                <select class="form-select form-select-sm fw-semibold border-secondary-subtle" style="width:auto;"
                        onchange="location.href='?view=product&product=<?= (int)$prodDetail['id'] ?>&currency='+this.value">
                  <?php foreach ($ALL_CURRENCIES as $cCode => $cMeta): ?>
                    <option value="<?= htmlspecialchars($cCode) ?>" <?= $ACTIVE_CURRENCY['code'] === $cCode ? 'selected' : '' ?>>
                      <?= htmlspecialchars(t($cMeta['region'])) ?> — <?= htmlspecialchars($cMeta['symbol']) ?> <?= htmlspecialchars($cCode) ?>
                    </option>
                  <?php endforeach; ?>
                </select>
              </div>
            </div>
          </div>

          <h6 class="fw-bold"><?= t('Описание товара') ?></h6>
          <p class="text-muted lh-lg mb-4"><?= nl2br(htmlspecialchars(t($prodDesc, $CURRENT_LANG, $pdo))) ?></p>

          <form method="post" class="d-flex flex-wrap align-items-center gap-3"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
            <input type="hidden" name="add_to_cart_id" value="<?= $prodDetail['id'] ?>">
            <div style="width:100px;">
              <input type="number" name="qty" value="1" min="1" max="99" class="form-control rounded-pill text-center fw-bold">
            </div>
            <button type="submit" class="btn btn-theme btn-lg rounded-pill px-5 fw-bold">
              <i class="bi bi-cart-plus-fill"></i> <?= t('В корзину') ?>
            </button>
          </form>
        </div>
      </div>
    </div>

    <!-- ОТЗЫВЫ ПОКУПАТЕЛЕЙ С УКАЗАТЕЛЕМ РЕЙТИНГА ДЛЯ КАЖДОГО ОТЗЫВА -->
    <div class="row g-4">
      <div class="col-lg-7">
        <div class="ali-surface p-4 shadow-sm">
          <div class="d-flex justify-content-between align-items-center mb-3">
            <h4 class="fw-bold mb-0"><i class="bi bi-chat-square-quote-fill" style="color:var(--ali-primary)"></i> <?= t('Отзывы покупателей') ?> (<?= count($reviewsList) ?>)</h4>
            <div class="fw-bold"><?= t('Общий рейтинг товара') ?>: <span class="badge bg-warning text-dark fs-6">★ <?= number_format((float)$prodDetail['rating'], 2) ?></span></div>
          </div>

          <div class="d-flex flex-column gap-3">
            <?php foreach ($reviewsList as $rev): ?>
              <div class="border rounded-4 p-3">
                <div class="d-flex justify-content-between align-items-center mb-1">
                  <strong><i class="bi bi-person-circle"></i> <?= htmlspecialchars($rev['author_name']) ?></strong>
                  <div>
                    <?= renderStars((float)$rev['rating']) ?>
                    <span class="badge bg-light text-dark border ms-1"><?= (int)$rev['rating'] ?>/5</span>
                  </div>
                </div>
                <p class="mb-1 small"><?= nl2br(htmlspecialchars(t($rev['comment'], $CURRENT_LANG, $pdo))) ?></p>
                <small class="text-muted" style="font-size:11px;"><?= htmlspecialchars($rev['created_at']) ?></small>
              </div>
            <?php endforeach; ?>
          </div>
        </div>
      </div>

      <div class="col-lg-5">
        <div class="ali-surface p-4 shadow-sm">
          <h5 class="fw-bold mb-3"><i class="bi bi-star-half text-warning"></i> <?= t('Оставить отзыв') ?></h5>
          <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
            <input type="hidden" name="product_id" value="<?= $prodDetail['id'] ?>">
            <div class="mb-2">
              <label class="form-label small fw-semibold"><?= t('Ваше имя и фамилия') ?></label>
              <input name="author_name" class="form-control" value="<?= htmlspecialchars($customerUser['name'] ?? '') ?>" required>
            </div>
            <div class="mb-2">
              <label class="form-label small fw-semibold"><?= t('Оценка (1–5)') ?></label>
              <select name="rating" class="form-select">
                <option value="5">★★★★★ — 5 (Отлично)</option>
                <option value="4">★★★★☆ — 4 (Хорошо)</option>
                <option value="3">★★★☆☆ — 3 (Нормально)</option>
                <option value="2">★★☆☆☆ — 2 (Ниже среднего)</option>
                <option value="1">★☆☆☆☆ — 1 (Плохо)</option>
              </select>
            </div>
            <div class="mb-3">
              <label class="form-label small fw-semibold"><?= t('Ваш отзыв о товаре') ?></label>
              <textarea name="comment" class="form-control" rows="3" required></textarea>
            </div>
            <button type="submit" name="submit_review" class="btn btn-theme w-100 rounded-pill fw-bold"><?= t('Отправить отзыв') ?></button>
          </form>
        </div>
      </div>
    </div>
  <?php endif; ?>

<?php elseif ($viewMode === 'account'): ?>
  <!-- ОТДЕЛЬНАЯ СТРАНИЦА МАГАЗИНА ДЛЯ ПОЛЬЗОВАТЕЛЕЙ (ВХОД, РЕГИСТРАЦИЯ И КАБИНЕТ ПОКУПАТЕЛЯ) -->
  <div class="ali-surface p-4 p-md-5 shadow-sm">
    <?php if ($authMessage): ?><div class="alert alert-success"><?= htmlspecialchars($authMessage) ?></div><?php endif; ?>
    <?php if ($authError): ?><div class="alert alert-danger"><?= htmlspecialchars($authError) ?></div><?php endif; ?>

    <?php if ($customerUser):
      $myOrdersStmt = $pdo->prepare("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC");
      $myOrdersStmt->execute([$customerUser['id']]);
      $myOrders = $myOrdersStmt->fetchAll(PDO::FETCH_ASSOC);
    ?>
      <div class="d-flex flex-wrap justify-content-between align-items-center pb-3 mb-4 border-bottom gap-2">
        <div>
          <h3 class="fw-bold mb-1"><i class="bi bi-person-badge-fill" style="color:var(--ali-primary)"></i> <?= t('Личный кабинет') ?>: <?= htmlspecialchars($customerUser['name']) ?></h3>
          <div class="text-muted small"><?= htmlspecialchars($customerUser['email']) ?> <?= !empty($customerUser['phone']) ? '• ' . htmlspecialchars($customerUser['phone']) : '' ?></div>
        </div>
        <a href="?customer_logout=1" class="btn btn-outline-danger rounded-pill px-4"><i class="bi bi-box-arrow-right"></i> <?= t('Выйти') ?></a>
      </div>

      <div class="row g-4">
        <div class="col-lg-8">
          <h5 class="fw-bold mb-3"><?= t('Мои заказы') ?> (<?= count($myOrders) ?>)</h5>
          <?php if (empty($myOrders)): ?>
            <p class="text-muted">У вас пока нет оформленных заказов. <a href="index.php"><?= t('Каталог товаров') ?></a></p>
          <?php else: ?>
            <div class="table-responsive">
              <table class="table align-middle small">
                <thead><tr><th>#</th><th>Дата</th><th>Способ оплаты</th><th>Адрес</th><th>Сумма</th></tr></thead>
                <tbody>
                  <?php foreach ($myOrders as $mo): ?>
                    <tr>
                      <td class="fw-bold">#<?= $mo['id'] ?></td>
                      <td><?= htmlspecialchars($mo['created_at']) ?></td>
                      <td><span class="badge bg-dark"><?= htmlspecialchars($mo['payment_method']) ?></span></td>
                      <td><?= htmlspecialchars($mo['delivery_address']) ?></td>
                      <td class="fw-bold text-danger"><?= alicmsFormatPrice((float)$mo['total_amount'], $ACTIVE_CURRENCY) ?></td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          <?php endif; ?>
        </div>
        <div class="col-lg-4">
          <div class="p-4 border rounded-4 bg-light text-dark">
            <h6 class="fw-bold mb-3"><i class="bi bi-shield-lock text-danger"></i> <?= t('Смена пароля') ?></h6>
            <form method="post">
              <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
              <div class="mb-2"><label class="form-label small">Текущий пароль</label><input type="password" name="current_password" class="form-control form-control-sm" required></div>
              <div class="mb-2"><label class="form-label small">Новый пароль (мин. 6 символов)</label><input type="password" name="new_password" class="form-control form-control-sm" minlength="6" required></div>
              <div class="mb-3"><label class="form-label small">Повторите новый пароль</label><input type="password" name="confirm_password" class="form-control form-control-sm" minlength="6" required></div>
              <button type="submit" name="customer_change_password" class="btn btn-dark btn-sm w-100 rounded-pill fw-bold">Обновить пароль</button>
            </form>
          </div>
        </div>
      </div>

    <?php else:
      $custResetTok = trim($_GET['reset_token'] ?? '');
      $custAuthMode = $custResetTok !== '' ? 'reset' : (isset($_GET['forgot']) ? 'forgot' : 'login');
    ?>
      <div class="row g-4">
        <div class="col-md-6">
          <div class="p-4 border rounded-4 h-100">
            <?php if ($custAuthMode === 'reset'):
              $cTokCheck = alicmsValidatePasswordResetToken($pdo, $custResetTok, 'customer', false);
            ?>
              <h4 class="fw-bold mb-3"><i class="bi bi-key-fill" style="color:var(--ali-primary)"></i> Новый пароль</h4>
              <?php if (empty($cTokCheck['valid'])): ?>
                <div class="alert alert-danger small"><?= htmlspecialchars($cTokCheck['error'] ?? 'Недействительный токен') ?></div>
                <a href="?view=account&forgot=1" class="btn btn-outline-dark btn-sm rounded-pill">Запросить новую ссылку</a>
              <?php else: ?>
                <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
                  <input type="hidden" name="reset_token" value="<?= htmlspecialchars($custResetTok) ?>">
                  <div class="mb-3"><label class="form-label small">Новый пароль (мин. 6 символов)</label><input type="password" name="new_password" class="form-control" minlength="6" required></div>
                  <div class="mb-4"><label class="form-label small">Подтвердите пароль</label><input type="password" name="new_password_confirm" class="form-control" minlength="6" required></div>
                  <button type="submit" name="customer_reset_confirm" class="btn btn-theme w-100 py-2 rounded-pill fw-bold">Сохранить пароль</button>
                </form>
              <?php endif; ?>
              <div class="mt-3"><a href="?view=account" class="small text-muted text-decoration-none">← Вернуться ко входу</a></div>

            <?php elseif ($custAuthMode === 'forgot'): ?>
              <h4 class="fw-bold mb-2"><i class="bi bi-envelope-paper-fill" style="color:var(--ali-primary)"></i> Восстановление пароля</h4>
              <p class="text-muted small mb-3">Введите Email, указанный при регистрации — мы отправим ссылку для сброса пароля.</p>
              <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
                <div class="mb-4"><label class="form-label small">Email</label><input type="email" name="forgot_email" class="form-control" required></div>
                <button type="submit" name="customer_forgot_request" class="btn btn-theme w-100 py-2 rounded-pill fw-bold">Отправить ссылку</button>
              </form>
              <div class="mt-3"><a href="?view=account" class="small text-muted text-decoration-none">← Вернуться ко входу</a></div>

            <?php else: ?>
              <h4 class="fw-bold mb-3"><i class="bi bi-box-arrow-in-right" style="color:var(--ali-primary)"></i> <?= t('Вход для покупателей') ?></h4>
              <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
                <div class="mb-3"><label class="form-label small">Email</label><input type="email" name="login_email" class="form-control" required></div>
                <div class="mb-2"><label class="form-label small"><?= t('Пароль') ?></label><input type="password" name="login_password" class="form-control" required></div>
                <div class="text-end mb-4"><a href="?view=account&forgot=1" class="small text-muted text-decoration-none">Забыли пароль?</a></div>
                <button type="submit" name="customer_login" class="btn btn-theme w-100 py-2 rounded-pill fw-bold"><?= t('Войти') ?></button>
              </form>
            <?php endif; ?>
          </div>
        </div>

        <div class="col-md-6">
          <div class="p-4 border rounded-4 h-100 bg-light text-dark">
            <h4 class="fw-bold mb-3"><i class="bi bi-person-plus-fill text-success"></i> <?= t('Регистрация покупателя') ?></h4>
            <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
              <div class="mb-2"><label class="form-label small"><?= t('Ваше имя и фамилия') ?></label><input name="reg_name" class="form-control" required></div>
              <div class="mb-2"><label class="form-label small">Email</label><input type="email" name="reg_email" class="form-control" required></div>
              <div class="mb-2"><label class="form-label small"><?= t('Телефон') ?></label><input name="reg_phone" class="form-control" placeholder="+995 5XX XX XX XX"></div>
              <div class="mb-3"><label class="form-label small"><?= t('Пароль') ?> (мин. 6 символов)</label><input type="password" name="reg_password" class="form-control" required></div>
              <button type="submit" name="customer_register" class="btn btn-dark w-100 py-2 rounded-pill fw-bold"><?= t('Зарегистрироваться') ?></button>
            </form>
          </div>
        </div>
      </div>
    <?php endif; ?>
  </div>

<?php elseif ($viewMode === 'cart'): ?>
  <!-- КОРЗИНА И ОФОРМЛЕНИЕ ЗАКАЗА -->
  <div class="ali-surface p-4 p-md-5 shadow-sm">
    <h3 class="fw-bold mb-4"><i class="bi bi-bag-check-fill" style="color:var(--ali-primary)"></i> <?= t('Корзина') ?> & <?= t('Оформление заказа') ?></h3>

    <?php if ($orderSuccess): ?>
      <div class="alert alert-success rounded-4 p-4">
        <h4 class="fw-bold"><i class="bi bi-check-circle-fill"></i> <?= t('Заказ успешно оформлен!') ?> #<?= $orderSuccess['id'] ?></h4>
        <p class="mb-2"><?= t('Итого к оплате:') ?> <strong><?= alicmsFormatPrice((float)$orderSuccess['total'], $ACTIVE_CURRENCY) ?></strong></p>
        <?php if ($orderSuccess['method'] === 'tbc'): ?>
          <div class="p-3 bg-white text-dark rounded-3 border"><strong>TBC Bank:</strong> Client ID <code><?= htmlspecialchars($settings['pay_tbc_client_id'] ?? '') ?></code> | IBAN: <code><?= htmlspecialchars($settings['pay_tbc_iban'] ?? '') ?></code></div>
        <?php elseif ($orderSuccess['method'] === 'bog'): ?>
          <div class="p-3 bg-white text-dark rounded-3 border"><strong>Bank of Georgia:</strong> Client ID <code><?= htmlspecialchars($settings['pay_bog_client_id'] ?? '') ?></code> | IBAN: <code><?= htmlspecialchars($settings['pay_bog_iban'] ?? '') ?></code></div>
        <?php elseif ($orderSuccess['method'] === 'transfer'): ?>
          <div class="p-3 bg-white text-dark rounded-3 border"><?= nl2br(htmlspecialchars(t($settings['pay_transfer_details'] ?? '', $CURRENT_LANG, $pdo))) ?> <strong>#<?= $orderSuccess['id'] ?></strong></div>
        <?php endif; ?>
        <a href="index.php" class="btn btn-theme rounded-pill mt-3 px-4"><?= t('Вернуться на витрину магазина') ?></a>
      </div>
    <?php elseif (empty($_SESSION['cart'])): ?>
      <div class="text-center py-5">
        <p class="fs-5 text-muted"><?= t('Ваша корзина пуста') ?></p>
        <a href="index.php" class="btn btn-theme rounded-pill px-4"><?= t('Каталог товаров') ?></a>
      </div>
    <?php else:
      $ids = array_keys($_SESSION['cart']);
      $in = implode(',', array_fill(0, count($ids), '?'));
      $cStmt = $pdo->prepare("SELECT * FROM products WHERE id IN ($in)");
      $cStmt->execute($ids);
      $cartProducts = $cStmt->fetchAll(PDO::FETCH_ASSOC);
      $grandTotal = 0.0;
    ?>
      <div class="row g-4">
        <div class="col-lg-7">
          <div class="table-responsive">
            <table class="table align-middle">
              <tbody>
                <?php foreach ($cartProducts as $cp):
                  $qty = $_SESSION['cart'][$cp['id']];
                  $sub = (float)$cp['price'] * $qty;
                  $grandTotal += $sub;
                ?>
                  <tr>
                    <td style="width:64px;"><img src="<?= htmlspecialchars($cp['image_url']) ?>" class="rounded" style="width:56px;height:56px;object-fit:cover;"></td>
                    <td><a href="?product=<?= $cp['id'] ?>" class="text-decoration-none fw-semibold"><?= htmlspecialchars(t($cp['title'], $CURRENT_LANG, $pdo)) ?></a></td>
                    <td>× <?= $qty ?></td>
                    <td class="fw-bold"><?= alicmsFormatPrice((float)$sub, $ACTIVE_CURRENCY) ?></td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
          <div class="d-flex justify-content-between align-items-center mt-3">
            <form method="post"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>"><button type="submit" name="clear_cart" class="btn btn-sm btn-outline-danger"><?= t('Очистить корзину') ?></button></form>
            <h4 class="fw-bold mb-0"><?= t('Итого к оплате:') ?> <span style="color:var(--ali-primary)"><?= alicmsFormatPrice((float)$grandTotal, $ACTIVE_CURRENCY) ?></span></h4>
          </div>
        </div>

        <div class="col-lg-5">
          <form method="post" class="p-4 border rounded-4"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
            <h5 class="fw-bold mb-3"><?= t('Оформление заказа') ?></h5>
            <div class="mb-2"><label class="form-label small"><?= t('Ваше имя и фамилия') ?></label><input name="customer_name" class="form-control" value="<?= htmlspecialchars($customerUser['name'] ?? '') ?>" required></div>
            <div class="mb-2"><label class="form-label small"><?= t('Телефон') ?></label><input name="customer_phone" class="form-control" value="<?= htmlspecialchars($customerUser['phone'] ?? '') ?>" placeholder="+995 5XX XX XX XX" required></div>
            <div class="mb-3"><label class="form-label small"><?= t('Адрес доставки') ?></label><textarea name="delivery_address" class="form-control" rows="2" required></textarea></div>

            <label class="form-label small fw-bold"><?= t('Способ оплаты') ?></label>
            <div class="d-flex flex-column gap-2 mb-3">
              <?php if (($settings['pay_online_enabled'] ?? '1') === '1'): ?>
                <label class="border rounded-3 p-2 d-flex align-items-center gap-2"><input type="radio" name="payment_method" value="online_card" checked><span><i class="bi bi-credit-card-2-front text-primary"></i> <?= t('Оплата онлайн банковской картой') ?></span></label>
              <?php endif; ?>
              <?php if (($settings['pay_tbc_enabled'] ?? '1') === '1'): ?>
                <label class="border rounded-3 p-2 d-flex align-items-center gap-2"><input type="radio" name="payment_method" value="tbc"><span><i class="bi bi-bank text-info"></i> <?= t('Картой TBC Bank (онлайн эквайринг)') ?></span></label>
              <?php endif; ?>
              <?php if (($settings['pay_bog_enabled'] ?? '1') === '1'): ?>
                <label class="border rounded-3 p-2 d-flex align-items-center gap-2"><input type="radio" name="payment_method" value="bog"><span><i class="bi bi-bank2 text-warning"></i> <?= t('Картой Bank of Georgia (BOG iPay)') ?></span></label>
              <?php endif; ?>
              <?php if (($settings['pay_transfer_enabled'] ?? '1') === '1'): ?>
                <label class="border rounded-3 p-2 d-flex align-items-center gap-2"><input type="radio" name="payment_method" value="transfer"><span><i class="bi bi-arrow-left-right text-success"></i> <?= t('Прямой банковский перевод (IBAN)') ?></span></label>
              <?php endif; ?>
              <?php if (($settings['pay_cod_enabled'] ?? '1') === '1'): ?>
                <label class="border rounded-3 p-2 d-flex align-items-center gap-2"><input type="radio" name="payment_method" value="cod"><span><i class="bi bi-truck text-danger"></i> <?= t('Оплата при получении товара (наложенный платёж / курьеру)') ?></span></label>
              <?php endif; ?>
            </div>

            <button type="submit" name="place_order" class="btn btn-theme w-100 py-2 fw-bold rounded-pill">
              <?= t('Подтвердить заказ') ?> (<?= alicmsFormatPrice((float)$grandTotal, $ACTIVE_CURRENCY) ?>)
            </button>
          </form>
        </div>
      </div>
    <?php endif; ?>
  </div>

<?php else: ?>
  <?php
    // Однократная авто-миграция при обновлении со старых версий: переносим боковое меню категорий и сортировку товаров в конструктор страницы home
    if ($currentSlug === 'home' && ($settings['v5_sidebar_migrated'] ?? '0') !== '1') {
        $homePageId = (int)($activePage['id'] ?? 1);
        $hasSidebarBlocks = (int)$pdo->query("SELECT COUNT(*) FROM page_blocks WHERE page_id = {$homePageId} AND block_type IN ('category_menu','product_sort')")->fetchColumn();
        if ($hasSidebarBlocks === 0) {
            $pdo->prepare("INSERT INTO page_blocks (page_id, block_type, col_width, title_ru, title_en, title_ka, title_uk, sort_order, is_active) VALUES (?, 'category_menu', 3, 'Категории', 'Categories', 'კატეგორიები', 'Категорії', 1, 1)")->execute([$homePageId]);
            $pdo->prepare("INSERT INTO page_blocks (page_id, block_type, col_width, title_ru, title_en, title_ka, title_uk, sort_order, is_active) VALUES (?, 'product_sort', 3, 'Сортировка товаров', 'Sort Products', 'პროდუქტების სორტირება', 'Сортування товарів', 2, 1)")->execute([$homePageId]);
            $pdo->prepare("UPDATE page_blocks SET col_width = 9 WHERE page_id = ? AND block_type NOT IN ('category_menu','product_sort') AND col_width = 12")->execute([$homePageId]);
        }
        $pdo->exec("REPLACE INTO settings (setting_key, setting_val) VALUES ('v5_sidebar_migrated', '1')");
        $bStmtReload = $pdo->prepare("SELECT * FROM page_blocks WHERE page_id = ? AND is_active = 1 ORDER BY sort_order ASC, id ASC");
        $bStmtReload->execute([$homePageId]);
        $pageBlocks = $bStmtReload->fetchAll(PDO::FETCH_ASSOC);
    }

    $pageLayout = alicmsBuildPageColumns($pageBlocks, $autoBalanceGrid, false);
    $leftSideBlocks = $pageLayout['left_blocks'];
    $rightSideBlocks = $pageLayout['right_blocks'];
    $adaptedPageBlocks = $pageLayout['main_blocks'];
    $leftAsideW = $pageLayout['left_w'];
    $rightAsideW = $pageLayout['right_w'];
    $mainSectionColW = $pageLayout['main_w'];

    // Функция рендера карточки бокового блока (левого или правого)
    $renderAsideCard = function (array $sBlk, string $sideKey) use ($CURRENT_LANG, $pdo, $categories, $currentSlug, $sortBy, $searchQ, $selectedCat): void {
        $sTitle = tField($sBlk, 'title', $CURRENT_LANG, $pdo);
        if ($sBlk['block_type'] === 'category_menu') {
            ?>
            <div class="ali-surface p-3 shadow-sm">
              <h6 class="fw-bold px-2 mb-2"><i class="bi bi-grid-3x3-gap-fill" style="color:var(--ali-primary)"></i> <?= htmlspecialchars($sTitle ?: t('Категории')) ?> (<?= count($categories) ?>)</h6>
              <div class="ali-cat-list">
                <a href="?slug=<?= urlencode($currentSlug) ?>&cat=0&sort=<?= urlencode($sortBy) ?><?= $searchQ !== '' ? '&q='.urlencode($searchQ) : '' ?>" class="ali-cat-item <?= $selectedCat === 0 ? 'active' : '' ?>">
                  <span><i class="bi bi-grid-fill me-1" style="color:var(--ali-primary)"></i> <?= t('Все категории') ?></span>
                  <span class="badge bg-light text-dark border"><?= array_sum(array_column($categories, 'prod_count')) ?></span>
                </a>
                <?php foreach ($categories as $c): ?>
                  <a href="?slug=<?= urlencode($currentSlug) ?>&cat=<?= $c['id'] ?>&sort=<?= urlencode($sortBy) ?><?= $searchQ !== '' ? '&q='.urlencode($searchQ) : '' ?>" class="ali-cat-item <?= $selectedCat === (int)$c['id'] ? 'active' : '' ?>">
                    <span class="text-truncate"><i class="bi <?= htmlspecialchars($c['icon']) ?> me-1"></i> <?= htmlspecialchars(tField($c, 'title', $CURRENT_LANG, $pdo)) ?></span>
                    <span class="badge bg-light text-secondary border"><?= (int)$c['prod_count'] ?></span>
                  </a>
                <?php endforeach; ?>
              </div>
            </div>
            <?php
        } elseif ($sBlk['block_type'] === 'product_sort') {
            ?>
            <div class="ali-surface p-3 shadow-sm">
              <label for="sidebarSortSelect_<?= $sideKey ?>_<?= (int)$sBlk['id'] ?>" class="form-label fw-bold small d-flex align-items-center gap-1 mb-2">
                <i class="bi bi-arrow-down-up" style="color:var(--ali-primary)"></i> <?= htmlspecialchars($sTitle ?: t('Сортировка товаров')) ?>
              </label>
              <form method="get" action="index.php">
                <input type="hidden" name="slug" value="<?= htmlspecialchars($currentSlug) ?>">
                <input type="hidden" name="cat" value="<?= $selectedCat ?>">
                <?php if ($searchQ !== ''): ?>
                  <input type="hidden" name="q" value="<?= htmlspecialchars($searchQ) ?>">
                <?php endif; ?>
                <select id="sidebarSortSelect_<?= $sideKey ?>_<?= (int)$sBlk['id'] ?>" name="sort" class="form-select form-select-sm shadow-none fw-semibold"
                        style="border-color: var(--ali-primary);" onchange="this.form.submit()">
                  <option value="popular" <?= $sortBy === 'popular' ? 'selected' : '' ?>>🔥 <?= t('По популярности (хиты продаж)') ?></option>
                  <option value="newest" <?= $sortBy === 'newest' ? 'selected' : '' ?>>🆕 <?= t('По новизне (сначала новые)') ?></option>
                  <option value="price_asc" <?= $sortBy === 'price_asc' ? 'selected' : '' ?>>💰 <?= t('По цене: сначала дешевле') ?></option>
                  <option value="price_desc" <?= $sortBy === 'price_desc' ? 'selected' : '' ?>>💎 <?= t('По цене: сначала дороже') ?></option>
                  <option value="rating" <?= $sortBy === 'rating' ? 'selected' : '' ?>>⭐ <?= t('По высокому рейтингу') ?></option>
                  <option value="discount" <?= $sortBy === 'discount' ? 'selected' : '' ?>>🏷️ <?= t('По размеру скидки') ?></option>
                </select>
              </form>
            </div>
            <?php
        }
    };
  ?>
  <!-- БЛОЧНЫЙ КОНСТРУКТОР СТРАНИЦ (ЛЕВАЯ БОКОВАЯ ПАНЕЛЬ + ЦЕНТРАЛЬНЫЙ КОНТЕНТ + ПРАВАЯ БОКОВАЯ ПАНЕЛЬ) -->
  <div class="row g-4">
    <?php if ($leftAsideW > 0): ?>
      <aside class="col-12 col-lg-<?= $leftAsideW ?>">
        <div class="d-flex flex-column gap-3">
          <?php foreach ($leftSideBlocks as $sBlk): ?>
            <?php $renderAsideCard($sBlk, 'left'); ?>
          <?php endforeach; ?>
        </div>
      </aside>
    <?php endif; ?>

    <section class="col-12 col-lg-<?= $mainSectionColW ?>">
      <div class="row g-3 align-items-stretch justify-content-center">
      <?php
        foreach ($adaptedPageBlocks as $blk):
          $pColW = (int)$blk['_adapted_w'];
          $bTitle = tField($blk, 'title', $CURRENT_LANG, $pdo);
          $bContent = tField($blk, 'content', $CURRENT_LANG, $pdo);
          $bCfg = json_decode($blk['config_json'] ?: '{}', true) ?: [];
      ?>
        <div class="col-12 col-lg-<?= $pColW ?>">

        <?php if ($blk['block_type'] === 'hero_banner'): ?>
          <div class="p-4 p-md-5 rounded-4 text-white mb-4 shadow-sm" style="background: var(--ali-hero-grad);">
            <?php if (!empty($bCfg['badge'])): ?><span class="badge bg-warning text-dark mb-2"><?= htmlspecialchars($bCfg['badge']) ?></span><?php endif; ?>
            <h2 class="fw-bold mb-2"><?= htmlspecialchars($bTitle) ?></h2>
            <p class="mb-0 opacity-90 fs-6"><?= nl2br(htmlspecialchars($bContent)) ?></p>
          </div>

        <?php elseif ($blk['block_type'] === 'category_menu'): ?>
          <!-- БЛОК КОНСТРУКТОРА: МЕНЮ КАТЕГОРИЙ -->
          <div class="ali-surface p-3 p-md-4 shadow-sm h-100">
            <h6 class="fw-bold mb-3"><i class="bi bi-grid-3x3-gap-fill" style="color:var(--ali-primary)"></i> <?= htmlspecialchars($bTitle ?: t('Категории')) ?> (<?= count($categories) ?>)</h6>
            <div class="d-flex flex-wrap gap-2">
              <a href="?slug=<?= urlencode($currentSlug) ?>&cat=0&sort=<?= urlencode($sortBy) ?><?= $searchQ !== '' ? '&q='.urlencode($searchQ) : '' ?>"
                 class="btn btn-sm rounded-pill <?= $selectedCat === 0 ? 'btn-theme fw-bold' : 'btn-light border' ?>">
                <i class="bi bi-grid-fill me-1"></i> <?= t('Все категории') ?> (<?= array_sum(array_column($categories, 'prod_count')) ?>)
              </a>
              <?php foreach ($categories as $c): ?>
                <a href="?slug=<?= urlencode($currentSlug) ?>&cat=<?= $c['id'] ?>&sort=<?= urlencode($sortBy) ?><?= $searchQ !== '' ? '&q='.urlencode($searchQ) : '' ?>"
                   class="btn btn-sm rounded-pill <?= $selectedCat === (int)$c['id'] ? 'btn-theme fw-bold' : 'btn-light border' ?>">
                  <i class="bi <?= htmlspecialchars($c['icon']) ?> me-1"></i> <?= htmlspecialchars(tField($c, 'title', $CURRENT_LANG, $pdo)) ?> (<?= (int)$c['prod_count'] ?>)
                </a>
              <?php endforeach; ?>
            </div>
          </div>

        <?php elseif ($blk['block_type'] === 'product_sort'): ?>
          <!-- БЛОК КОНСТРУКТОРА: СОРТИРОВКА ТОВАРОВ -->
          <div class="ali-surface p-3 shadow-sm h-100 d-flex flex-wrap align-items-center justify-content-between gap-2">
            <label for="flowSortSelect_<?= (int)$blk['id'] ?>" class="fw-bold small mb-0 d-flex align-items-center gap-1">
              <i class="bi bi-arrow-down-up" style="color:var(--ali-primary)"></i> <?= htmlspecialchars($bTitle ?: t('Сортировка товаров')) ?>:
            </label>
            <form method="get" action="index.php" class="flex-grow-1" style="max-width: 340px;">
              <input type="hidden" name="slug" value="<?= htmlspecialchars($currentSlug) ?>">
              <input type="hidden" name="cat" value="<?= $selectedCat ?>">
              <?php if ($searchQ !== ''): ?>
                <input type="hidden" name="q" value="<?= htmlspecialchars($searchQ) ?>">
              <?php endif; ?>
              <select id="flowSortSelect_<?= (int)$blk['id'] ?>" name="sort" class="form-select form-select-sm shadow-none fw-semibold"
                      style="border-color: var(--ali-primary);" onchange="this.form.submit()">
                <option value="popular" <?= $sortBy === 'popular' ? 'selected' : '' ?>>🔥 <?= t('По популярности (хиты продаж)') ?></option>
                <option value="newest" <?= $sortBy === 'newest' ? 'selected' : '' ?>>🆕 <?= t('По новизне (сначала новые)') ?></option>
                <option value="price_asc" <?= $sortBy === 'price_asc' ? 'selected' : '' ?>>💰 <?= t('По цене: сначала дешевле') ?></option>
                <option value="price_desc" <?= $sortBy === 'price_desc' ? 'selected' : '' ?>>💎 <?= t('По цене: сначала дороже') ?></option>
                <option value="rating" <?= $sortBy === 'rating' ? 'selected' : '' ?>>⭐ <?= t('По высокому рейтингу') ?></option>
                <option value="discount" <?= $sortBy === 'discount' ? 'selected' : '' ?>>🏷️ <?= t('По размеру скидки') ?></option>
              </select>
            </form>
          </div>

        <?php elseif ($blk['block_type'] === 'search_bar'): ?>
          <!-- БЛОК КОНСТРУКТОРА: СТРОКА ПОИСКА -->
          <div class="ali-surface p-4 mb-4 shadow-sm">
            <?php if ($bTitle): ?><h5 class="fw-bold mb-2"><?= htmlspecialchars($bTitle) ?></h5><?php endif; ?>
            <form method="get" action="index.php" class="input-group input-group-lg border border-2 <?= $searchShapeClass ?> overflow-hidden" style="border-color: var(--ali-primary) !important;">
              <input type="hidden" name="cat" value="<?= $selectedCat ?>">
              <input type="hidden" name="sort" value="<?= htmlspecialchars($sortBy) ?>">
              <input name="q" type="text" class="form-control border-0 shadow-none <?= $searchShape === 'rect' ? 'rounded-0' : '' ?>" value="<?= htmlspecialchars($searchQ) ?>" placeholder="<?= t('Искать товары, бренды, категории...') ?>">
              <button class="btn btn-theme px-4 fw-bold <?= $searchShape === 'rect' ? 'rounded-0' : '' ?>"><i class="bi bi-search"></i></button>
            </form>
          </div>

        <?php elseif ($blk['block_type'] === 'category_slider'): ?>
          <div class="ali-surface p-3 p-md-4 mb-4 shadow-sm">
            <div class="d-flex justify-content-between align-items-center mb-3">
              <div>
                <h5 class="fw-bold mb-0"><i class="bi bi-images" style="color:var(--ali-primary)"></i> <?= htmlspecialchars($bTitle) ?></h5>
                <?php if ($bContent): ?><small class="text-muted"><?= htmlspecialchars($bContent) ?></small><?php endif; ?>
              </div>
              <div class="d-flex gap-1">
                <button type="button" class="btn btn-sm btn-outline-secondary rounded-circle" onclick="scrollCatSlider(-480)"><i class="bi bi-chevron-left"></i></button>
                <button type="button" class="btn btn-sm btn-outline-secondary rounded-circle" onclick="scrollCatSlider(480)"><i class="bi bi-chevron-right"></i></button>
              </div>
            </div>
            <div id="cat-slider-track" class="cat-slider-track">
              <?php foreach ($categories as $c): ?>
                <a href="?slug=home&cat=<?= $c['id'] ?>" class="cat-slide-card">
                  <img src="<?= htmlspecialchars($c['image_url'] ?: 'https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=400') ?>" class="cat-slide-img" alt="" loading="lazy">
                  <div class="p-2 text-center">
                    <div class="fw-semibold small text-truncate"><?= htmlspecialchars(tField($c, 'title', $CURRENT_LANG, $pdo)) ?></div>
                    <span class="badge bg-light text-dark border mt-1"><?= (int)$c['prod_count'] ?></span>
                  </div>
                </a>
              <?php endforeach; ?>
            </div>
          </div>

        <?php elseif ($blk['block_type'] === 'rich_text' || $blk['block_type'] === 'promo_cards'): ?>
          <div class="ali-surface p-4 p-md-5 mb-4 shadow-sm">
            <h3 class="fw-bold mb-3"><?= htmlspecialchars($bTitle) ?></h3>
            <div class="fs-6 lh-lg"><?= nl2br(htmlspecialchars($bContent)) ?></div>
          </div>

        <?php elseif ($blk['block_type'] === 'payment_info'): ?>
          <div class="ali-surface p-4 p-md-5 mb-4 shadow-sm">
            <h3 class="fw-bold mb-3"><?= htmlspecialchars($bTitle) ?></h3>
            <p class="fs-6 mb-4"><?= nl2br(htmlspecialchars($bContent)) ?></p>
            <div class="row g-3">
              <div class="col-md-4"><div class="p-3 border rounded-4 h-100"><h6 class="fw-bold text-info"><i class="bi bi-bank"></i> TBC Bank</h6><p class="small mb-0">IBAN: <code><?= htmlspecialchars($settings['pay_tbc_iban'] ?? '') ?></code></p></div></div>
              <div class="col-md-4"><div class="p-3 border rounded-4 h-100"><h6 class="fw-bold text-warning"><i class="bi bi-bank2"></i> Bank of Georgia</h6><p class="small mb-0">IBAN: <code><?= htmlspecialchars($settings['pay_bog_iban'] ?? '') ?></code></p></div></div>
              <div class="col-md-4"><div class="p-3 border rounded-4 h-100"><h6 class="fw-bold text-danger"><i class="bi bi-truck"></i> COD</h6><p class="small mb-0"><?= htmlspecialchars(t($settings['pay_cod_note'] ?? '', $CURRENT_LANG, $pdo)) ?></p></div></div>
            </div>
          </div>

        <?php elseif ($blk['block_type'] === 'product_grid'): ?>
          <div id="catalog" class="ali-surface p-3 rounded-4 shadow-sm mb-3 d-flex flex-wrap justify-content-between align-items-center gap-3">
            <div>
              <h5 class="fw-bold mb-0"><?= htmlspecialchars($bTitle ?: t('Каталог товаров')) ?></h5>
              <small class="text-muted"><?= t('Найдено товаров:') ?> <?= $totalItems ?> (<?= t('Страница') ?> <?= $pageNum ?> <?= t('из') ?> <?= $totalPages ?>)</small>
            </div>
            <div class="d-flex flex-wrap align-items-center gap-3">
              <div class="d-flex align-items-center gap-2">
                <label class="small fw-semibold mb-0"><?= t('Карточек в строке (0–7):') ?></label>
                <select class="form-select form-select-sm" style="width:auto" onchange="setCols(Number(this.value))">
                  <?php for ($i = 0; $i <= 7; $i++): ?>
                    <option value="<?= $i ?>" <?= $defaultCols === $i ? 'selected' : '' ?>><?= $i ?></option>
                  <?php endfor; ?>
                </select>
              </div>
              <div class="d-flex align-items-center gap-2">
                <label class="small fw-semibold mb-0"><?= t('Ширина контента:') ?></label>
                <select class="form-select form-select-sm" style="width:auto" onchange="setWidth(this.value)">
                  <?php foreach (['1140px', '1320px', '1600px', '100%'] as $w): ?>
                    <option value="<?= $w ?>" <?= $defaultWidth === $w ? 'selected' : '' ?>><?= $w ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
            </div>
          </div>

          <div id="product-grid" class="ali-product-grid-custom <?= $defaultCols === 0 ? 'cols-0' : '' ?>">
            <?php foreach ($products as $p):
              $disc = ($p['old_price'] && $p['old_price'] > $p['price'])
                    ? round((1 - $p['price'] / $p['old_price']) * 100) : 0;
            ?>
              <div>
                <div class="ali-product-card">
                  <!-- Клик по фото или названию открывает полную карточку товара с отзывами и рейтингом -->
                  <a href="?product=<?= $p['id'] ?>" class="ali-product-link">
                    <div class="ali-product-img-wrap">
                      <img src="<?= htmlspecialchars($p['image_url']) ?>" alt="" loading="lazy">
                      <?php if ($disc > 0): ?><span class="ali-discount-badge">-<?= $disc ?>%</span><?php endif; ?>
                      <span class="ali-rating-pill">★ <?= number_format((float)$p['rating'], 2) ?></span>
                    </div>
                  </a>
                  <div class="p-3 d-flex flex-column flex-grow-1">
                    <a href="?product=<?= $p['id'] ?>" class="ali-product-link mb-1">
                      <div class="ali-prod-title fw-semibold small"><?= htmlspecialchars($p['display_title']) ?></div>
                    </a>
                    <!-- Общий рейтинг каждого товара на карточке магазина -->
                    <div class="small mb-2">
                      <?= renderStars((float)$p['rating']) ?>
                      <strong><?= number_format((float)$p['rating'], 2) ?></strong>
                      <span class="text-muted">(<?= (int)$p['reviews_count'] ?>) • <?= t('Продано') ?>: <?= (int)$p['sold_count'] ?></span>
                    </div>
                    <div class="mb-2">
                      <?php if ((int)$p['stock_qty'] > 0): ?>
                        <span class="badge bg-success-subtle text-success border border-success-subtle" style="font-size:11px;"><?= t('В наличии') ?>: <?= (int)$p['stock_qty'] ?> шт.</span>
                      <?php else: ?>
                        <span class="badge bg-secondary-subtle text-secondary" style="font-size:11px;"><?= t('Нет в наличии') ?></span>
                      <?php endif; ?>
                    </div>
                    <div class="mt-auto">
                      <div class="d-flex align-items-center justify-content-between gap-1 flex-wrap mb-1">
                        <div class="fw-bold fs-5" style="color:var(--ali-primary);">
                          <?= alicmsFormatPrice((float)$p['price'], $ACTIVE_CURRENCY) ?>
                          <?php if ($p['old_price']): ?>
                            <small class="text-muted text-decoration-line-through fs-6 fw-normal"><?= alicmsFormatPrice((float)$p['old_price'], $ACTIVE_CURRENCY) ?></small>
                          <?php endif; ?>
                        </div>
                        <select class="form-select form-select-sm py-0 px-2 bg-light border text-dark fw-semibold"
                                style="width:auto; font-size:11px; height:24px; border-radius:12px;"
                                title="<?= t('Валюта / Регион') ?>"
                                onchange="location.href='?slug=<?= urlencode($currentSlug) ?>&view=<?= urlencode($viewMode) ?>&cat=<?= $selectedCat ?>&sort=<?= urlencode($sortBy) ?><?= $searchQ !== '' ? '&q='.urlencode($searchQ) : '' ?>&currency='+this.value">
                          <?php foreach ($ALL_CURRENCIES as $cCode => $cMeta): ?>
                            <option value="<?= htmlspecialchars($cCode) ?>" <?= $ACTIVE_CURRENCY['code'] === $cCode ? 'selected' : '' ?>>
                              <?= htmlspecialchars($cMeta['symbol']) ?> <?= htmlspecialchars($cCode) ?> · <?= htmlspecialchars(t($cMeta['region'])) ?>
                            </option>
                          <?php endforeach; ?>
                        </select>
                      </div>
                      <?php if ($ACTIVE_CURRENCY['code'] !== 'GEL'): ?>
                        <div class="text-muted mb-1" style="font-size:11px;">
                          <?= t('Цена в GEL') ?>: <strong><?= number_format((float)$p['price'], 2, '.', ' ') ?> ₾</strong>
                        </div>
                      <?php endif; ?>
                      <form method="post" class="mt-2"><input type="hidden" name="csrf_token" value="<?= htmlspecialchars($storeCsrf) ?>">
                        <input type="hidden" name="add_to_cart_id" value="<?= $p['id'] ?>">
                        <button type="submit" class="btn btn-theme btn-sm w-100 rounded-pill fw-semibold">
                          <i class="bi bi-cart-plus"></i> <?= t('В корзину') ?>
                        </button>
                      </form>
                    </div>
                  </div>
                </div>
              </div>
            <?php endforeach; ?>
          </div>

          <?php if ($totalPages > 1): ?>
            <nav class="mt-4 d-flex justify-content-center">
              <ul class="pagination pagination-sm flex-wrap">
                <?php for ($pNum = 1; $pNum <= $totalPages; $pNum++): ?>
                  <li class="page-item <?= $pNum === $pageNum ? 'active' : '' ?>">
                    <a class="page-link <?= $pNum === $pageNum ? 'btn-theme' : 'text-dark' ?>" href="?slug=<?= urlencode($currentSlug) ?>&cat=<?= $selectedCat ?>&sort=<?= urlencode($sortBy) ?>&q=<?= urlencode($searchQ) ?>&page=<?= $pNum ?>"><?= $pNum ?></a>
                  </li>
                <?php endfor; ?>
              </ul>
            </nav>
          <?php endif; ?>
        <?php endif; ?>
        </div>
      <?php endforeach; ?>
      </div>
    </section>

    <?php if ($rightAsideW > 0): ?>
      <aside class="col-12 col-lg-<?= $rightAsideW ?>">
        <div class="d-flex flex-column gap-3">
          <?php foreach ($rightSideBlocks as $sBlk): ?>
            <?php $renderAsideCard($sBlk, 'right'); ?>
          <?php endforeach; ?>
        </div>
      </aside>
    <?php endif; ?>
  </div>
<?php endif; ?>
</main>

<!-- ПОДВАЛ САЙТА ИЗ БЛОКОВ КОНСТРУКТОРА С РЕГУЛИРОВКОЙ РАЗМЕРОВ БЛОКОВ (col-lg-1..12) -->
<footer class="mt-5 pt-5 pb-4 text-white" style="background: var(--ali-topbar); border-top: 3px solid var(--ali-primary);">
  <div class="ali-footer-container <?= $resolvedFooterWidth === '100%' ? 'is-full-width' : '' ?>">
    <div class="row g-4 pb-4 border-bottom border-secondary border-opacity-25 justify-content-center">
      <?php
        $adaptedFooterBlocks = alicmsComputeAdaptiveGrid($footerBlocks, $autoBalanceGrid);
        foreach ($adaptedFooterBlocks as $fb):
          $fColW = (int)$fb['_adapted_w'];
      ?>
        <div class="col-12 col-lg-<?= $fColW ?>">
          <?php if ($fb['block_type'] === 'logo'): ?>
            <a href="index.php" class="d-inline-flex align-items-center gap-2 text-decoration-none mb-3">
              <?php if ($footerLogoUrl !== ''): ?>
                <img src="<?= htmlspecialchars($footerLogoUrl) ?>" alt="<?= htmlspecialchars($siteTitle) ?>" style="height:<?= $footerLogoH ?>px; width:auto; object-fit:contain;">
              <?php else: ?>
                <span class="fw-black fs-3 text-white"><?= htmlspecialchars(mb_substr($siteTitle, 0, 3)) ?><span style="color:var(--ali-primary)"><?= htmlspecialchars(mb_substr($siteTitle, 3)) ?></span></span>
              <?php endif; ?>
            </a>
            <p class="small text-white-50 mb-3">
              <?= nl2br(htmlspecialchars($settings['footer_about_' . $CURRENT_LANG] ?? ($settings['footer_about_ru'] ?? ''))) ?>
            </p>
            <?php if (($settings['footer_show_socials'] ?? '1') === '1' && !empty($socialLinks)): ?>
              <div class="d-flex flex-wrap gap-2">
                <?php foreach ($socialLinks as $soc): ?>
                  <a href="<?= htmlspecialchars($soc['url']) ?>" target="_blank" rel="noopener"
                     class="btn btn-sm rounded-pill text-white d-inline-flex align-items-center gap-1 px-3"
                     style="background:<?= htmlspecialchars($soc['color'] ?? '#333') ?>; border:none;">
                    <i class="bi <?= htmlspecialchars($soc['icon']) ?>"></i>
                    <span class="small"><?= htmlspecialchars($soc['name']) ?></span>
                  </a>
                <?php endforeach; ?>
              </div>
            <?php endif; ?>

          <?php elseif ($fb['block_type'] === 'nav_menu'): ?>
            <h6 class="fw-bold text-uppercase small mb-3 text-warning"><?= htmlspecialchars(tField($fb, 'title', $CURRENT_LANG, $pdo) ?: t('Страницы')) ?></h6>
            <ul class="list-unstyled d-flex flex-column gap-2 small mb-0">
              <?php foreach ($headerMenuPages as $mp): ?>
                <li>
                  <a href="?slug=<?= urlencode($mp['slug']) ?>" class="text-white-50 text-decoration-none">
                    <i class="bi bi-chevron-right small"></i> <?= htmlspecialchars(tField($mp, 'title', $CURRENT_LANG, $pdo)) ?>
                  </a>
                </li>
              <?php endforeach; ?>
              <li><a href="?view=account" class="text-warning text-decoration-none"><i class="bi bi-person-circle"></i> <?= t('Вход / Регистрация') ?></a></li>
            </ul>

          <?php elseif ($fb['block_type'] === 'contacts_pay'): ?>
            <h6 class="fw-bold text-uppercase small mb-3 text-warning"><?= htmlspecialchars(tField($fb, 'title', $CURRENT_LANG, $pdo)) ?></h6>
            <p class="small text-white-50 mb-3">
              <?= nl2br(htmlspecialchars($settings['footer_contacts_' . $CURRENT_LANG] ?? ($settings['footer_contacts_ru'] ?? ''))) ?>
            </p>
            <?php if (($settings['footer_show_payments'] ?? '1') === '1'): ?>
              <div class="d-flex flex-wrap align-items-center gap-2">
                <?php if (($settings['pay_tbc_enabled'] ?? '1') === '1'): ?>
                  <span class="bg-white rounded-3 px-2 py-1 d-inline-flex align-items-center shadow-sm" title="TBC Bank">
                    <svg width="76" height="24" viewBox="0 0 110 32" xmlns="http://www.w3.org/2000/svg">
                      <circle cx="16" cy="16" r="12" fill="#00A3E0"/>
                      <path d="M11 16h10M16 11v10" stroke="#fff" stroke-width="2.5" stroke-linecap="round"/>
                      <text x="34" y="21" font-family="Inter,Arial,sans-serif" font-weight="800" font-size="14" fill="#0A2540">TBC</text>
                      <text x="67" y="21" font-family="Inter,Arial,sans-serif" font-weight="600" font-size="12" fill="#00A3E0">BANK</text>
                    </svg>
                  </span>
                <?php endif; ?>
                <?php if (($settings['pay_bog_enabled'] ?? '1') === '1'): ?>
                  <span class="bg-white rounded-3 px-2 py-1 d-inline-flex align-items-center shadow-sm" title="Bank of Georgia">
                    <svg width="86" height="24" viewBox="0 0 124 32" xmlns="http://www.w3.org/2000/svg">
                      <circle cx="16" cy="16" r="12" fill="#FF6000"/>
                      <path d="M12 19c1.5-4 6.5-4 8 0" stroke="#fff" stroke-width="2.4" fill="none" stroke-linecap="round"/>
                      <circle cx="16" cy="12" r="2.2" fill="#fff"/>
                      <text x="33" y="21" font-family="Inter,Arial,sans-serif" font-weight="800" font-size="14" fill="#212529">BOG</text>
                      <text x="68" y="21" font-family="Inter,Arial,sans-serif" font-weight="700" font-size="12" fill="#FF6000">iPay</text>
                    </svg>
                  </span>
                <?php endif; ?>
                <?php if (($settings['pay_online_enabled'] ?? '1') === '1'): ?>
                  <span class="bg-white rounded-3 px-2 py-1 d-inline-flex align-items-center shadow-sm" title="Visa">
                    <svg width="54" height="24" viewBox="0 0 80 32" xmlns="http://www.w3.org/2000/svg">
                      <text x="10" y="22" font-family="Inter,Arial,sans-serif" font-style="italic" font-weight="900" font-size="18" fill="#1A1F71">VISA</text>
                    </svg>
                  </span>
                  <span class="bg-white rounded-3 px-2 py-1 d-inline-flex align-items-center shadow-sm" title="Mastercard">
                    <svg width="46" height="24" viewBox="0 0 64 32" xmlns="http://www.w3.org/2000/svg">
                      <circle cx="24" cy="16" r="10" fill="#EB001B"/>
                      <circle cx="38" cy="16" r="10" fill="#F79E1B" fill-opacity="0.88"/>
                    </svg>
                  </span>
                <?php endif; ?>
                <?php if (($settings['pay_transfer_enabled'] ?? '1') === '1'): ?>
                  <span class="bg-white rounded-3 px-2 py-1 d-inline-flex align-items-center shadow-sm" title="IBAN Bank Transfer">
                    <svg width="68" height="24" viewBox="0 0 96 32" xmlns="http://www.w3.org/2000/svg">
                      <rect x="4" y="6" width="20" height="20" rx="4" fill="#0CA678"/>
                      <path d="M9 14h10M16 11l3 3-3 3M19 19H9M12 16l-3 3 3 3" stroke="#fff" stroke-width="1.8" fill="none" stroke-linecap="round"/>
                      <text x="29" y="21" font-family="Inter,Arial,sans-serif" font-weight="800" font-size="13" fill="#0B3D2E">IBAN</text>
                    </svg>
                  </span>
                <?php endif; ?>
                <?php if (($settings['pay_cod_enabled'] ?? '1') === '1'): ?>
                  <span class="bg-white rounded-3 px-2 py-1 d-inline-flex align-items-center shadow-sm" title="Cash on Delivery">
                    <svg width="64" height="24" viewBox="0 0 90 32" xmlns="http://www.w3.org/2000/svg">
                      <rect x="4" y="6" width="20" height="20" rx="4" fill="#E11D48"/>
                      <path d="M8 16h12M14 11v10" stroke="#fff" stroke-width="2" stroke-linecap="round"/>
                      <text x="29" y="21" font-family="Inter,Arial,sans-serif" font-weight="800" font-size="13" fill="#881337">COD</text>
                    </svg>
                  </span>
                <?php endif; ?>
              </div>
            <?php endif; ?>

          <?php elseif ($fb['block_type'] === 'search_bar'): ?>
            <h6 class="fw-bold text-uppercase small mb-3 text-warning"><?= htmlspecialchars(tField($fb, 'title', $CURRENT_LANG, $pdo) ?: 'Поиск') ?></h6>
            <form method="get" action="index.php" class="input-group input-group-sm">
              <input name="q" type="text" class="form-control" placeholder="<?= t('Искать товары, бренды, категории...') ?>">
              <button class="btn btn-theme"><i class="bi bi-search"></i></button>
            </form>

          <?php elseif ($fb['block_type'] === 'socials'): ?>
            <div class="d-flex flex-wrap gap-2">
              <?php foreach ($socialLinks as $soc): ?>
                <a href="<?= htmlspecialchars($soc['url']) ?>" target="_blank" class="btn btn-sm rounded-pill text-white" style="background:<?= htmlspecialchars($soc['color'] ?? '#333') ?>;">
                  <i class="bi <?= htmlspecialchars($soc['icon']) ?>"></i> <?= htmlspecialchars($soc['name']) ?>
                </a>
              <?php endforeach; ?>
            </div>

          <?php elseif ($fb['block_type'] === 'custom_text'): ?>
            <h6 class="fw-bold text-uppercase small mb-2 text-warning"><?= htmlspecialchars(tField($fb, 'title', $CURRENT_LANG, $pdo)) ?></h6>
            <p class="small text-white-50 mb-0"><?= nl2br(htmlspecialchars(tField($fb, 'content', $CURRENT_LANG, $pdo))) ?></p>
          <?php endif; ?>
        </div>
      <?php endforeach; ?>
    </div>

    <div class="pt-3 d-flex flex-wrap justify-content-between align-items-center small text-white-50 gap-2">
      <div><?= htmlspecialchars($settings['footer_copyright_' . $CURRENT_LANG] ?? ($settings['footer_copyright_ru'] ?? '© 2026 AliCMS')) ?></div>
      <div>RU • EN • KA • UK</div>
    </div>
  </div>
</footer>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script>
  function setCols(cols) {
    document.documentElement.style.setProperty('--ali-grid-cols', cols);
    const g = document.getElementById('product-grid');
    if (g) g.classList.toggle('cols-0', cols === 0);
  }
  function setWidth(w) {
    document.documentElement.style.setProperty('--ali-container-max', w);
    document.querySelectorAll('.ali-dynamic-container').forEach(el => el.classList.toggle('is-full-width', w === '100%'));
  }
  function scrollCatSlider(offset) {
    const track = document.getElementById('cat-slider-track');
    if (track) track.scrollBy({ left: offset, behavior: 'smooth' });
  }
</script>
</body>
</html>
