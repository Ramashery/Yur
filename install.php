<?php
// install.php — Установщик AliCMS v5.8.3
if (version_compare(PHP_VERSION, '7.4.0', '<')) {
    header('Content-Type: text/html; charset=utf-8');
    exit('Для работы AliCMS v5.8.3 требуется PHP 7.4 или выше. Текущая версия PHP: ' . htmlspecialchars(PHP_VERSION));
}
session_start();
require_once __DIR__ . '/demo_catalog.php';
require_once __DIR__ . '/security_core.php';

$error = '';
$success = false;
$generatedMasterKey = null;

$DEFAULT_CATEGORIES = [
    ['phones-telecom', 'bi-phone', 'https://images.unsplash.com/photo-1511707171634-5f897ff02aa9?w=400', 'Смартфоны и телекоммуникации', 'Phones & Telecommunications', 'სმარტფონები და კომუნიკაცია', 'Смартфони та телекомунікації'],
    ['computers-office', 'bi-laptop', 'https://images.unsplash.com/photo-1496181133206-80ce9b88a853?w=400', 'Компьютеры, ноутбуки и офис', 'Computers, Laptops & Office', 'კომპიუტერები და ოფისი', 'Комп’ютери, ноутбуки та офіс'],
    ['consumer-electronics', 'bi-headphones', 'https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=400', 'Потребительская электроника', 'Consumer Electronics', 'სამომხმარებლო ელექტრონიკა', 'Споживча електроніка'],
    ['home-appliances', 'bi-house-gear', 'https://images.unsplash.com/photo-1558317374-067fb5f30001?w=400', 'Бытовая техника', 'Home Appliances', 'საყოფაცხოვრებო ტექნიკა', 'Побутова техніка'],
    ['womens-fashion', 'bi-gender-female', 'https://images.unsplash.com/photo-1515886657613-9f3515b0c78f?w=400', 'Женская одежда и мода', "Women's Fashion & Clothing", 'ქალის ტანსაცმელი და მოდა', 'Жіночий одяг та мода'],
    ['mens-fashion', 'bi-gender-male', 'https://images.unsplash.com/photo-1617137968427-85924c800a22?w=400', 'Мужская одежда и стиль', "Men's Fashion & Clothing", 'მამაკაცის ტანსაცმელი', 'Чоловічий одяг та стиль'],
    ['watches-jewelry', 'bi-smartwatch', 'https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=400', 'Часы, украшения и аксессуары', 'Watches, Jewelry & Accessories', 'საათები და სამკაულები', 'Годинники, прикраси та аксесуари'],
    ['bags-shoes', 'bi-bag', 'https://images.unsplash.com/photo-1553062407-98eeb64c6a62?w=400', 'Сумки, чемоданы и обувь', 'Bags, Luggage & Shoes', 'ჩანთები და ფეხსაცმელი', 'Сумки, валізи та взуття'],
    ['home-garden', 'bi-house-heart', 'https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=400', 'Дом, сад, мебель и декор', 'Home, Garden & Furniture', 'სახლი, ბაღი და ავეჯი', 'Дім, сад, меблі та декор'],
    ['beauty-health', 'bi-heart-pulse', 'https://images.unsplash.com/photo-1596462502278-27bfdc403348?w=400', 'Красота, косметика и здоровье', 'Beauty, Cosmetics & Health', 'სილამაზე და ჯანმრთელობა', 'Краса, косметика та здоров’я'],
    ['mother-kids-toys', 'bi-emoji-smile', 'https://images.unsplash.com/photo-1515488042361-ee00e0ddd4e4?w=400', 'Детские товары, игрушки и мамам', 'Mother, Kids & Toys', 'საბავშვო და სათამაშოები', 'Дитячі товари та іграшки'],
    ['sports-outdoors', 'bi-bicycle', 'https://images.unsplash.com/photo-1517836357463-d25dfeac3438?w=400', 'Спорт, туризм и активный отдых', 'Sports & Outdoor Entertainment', 'სპორტი და ტურიზმი', 'Спорт, туризм і відпочинок'],
    ['automobiles-moto', 'bi-car-front', 'https://images.unsplash.com/photo-1492144534655-ae79c964c9d7?w=400', 'Автотовары и мотоциклы', 'Automobiles & Motorcycles', 'ავტო და მოტო ნაწილები', 'Автотовари та мотоцикли'],
    ['tools-improvement', 'bi-tools', 'https://images.unsplash.com/photo-1504148455328-c376907d081c?w=400', 'Строительство, ремонт и инструменты', 'Tools & Home Improvement', 'ინსტრუმენტები და რემონტი', 'Будівництво та інструменти'],
    ['security-smarthome', 'bi-shield-check', 'https://images.unsplash.com/photo-1558002038-1055907df827?w=400', 'Безопасность, камеры и умный дом', 'Security, CCTV & Smart Home', 'უსაფრთხოება და ჭკვიანი სახლი', 'Безпека та розумний дім'],
    ['lights-lighting', 'bi-lightbulb', 'https://images.unsplash.com/photo-1513506003901-1e6a229e2d15?w=400', 'Освещение и электрика', 'Lights & Lighting', 'განათება და ელექტროობა', 'Освітлення та електрика'],
    ['food-groceries', 'bi-cup-hot', 'https://images.unsplash.com/photo-1559056199-641a0ac8b55e?w=400', 'Продукты питания и напитки', 'Food, Tea, Coffee & Groceries', 'საკვები და სასმელები', 'Продукти харчування та напої'],
    ['pet-supplies', 'bi-paw', 'https://images.unsplash.com/photo-1583511655857-d19b40a7a54e?w=400', 'Зоотовары и уход за питомцами', 'Pet Products & Supplies', 'ზოომაღაზია და ცხოველები', 'Зоотовари для тварин'],
    ['gaming-vr', 'bi-controller', 'https://images.unsplash.com/photo-1593305841991-05c297ba4575?w=400', 'Гейминг, консоли и VR', 'Gaming, Consoles & VR', 'გეიმინგი და კონსოლები', 'Геймінг, консолі та VR'],
    ['books-hobbies', 'bi-book', 'https://images.unsplash.com/photo-1513364776144-60967b0f800f?w=400', 'Книги, канцелярия и хобби', 'Books, Stationery & Hobbies', 'წიგნები და საკანცელარიო', 'Книги, канцелярія та хобі'],
    ['musical-instruments', 'bi-music-note-beamed', 'https://images.unsplash.com/photo-1511379938547-c1f69419868d?w=400', 'Музыкальные инструменты и студия', 'Musical Instruments & Audio', 'მუსიკალური ინსტრუმენტები', 'Музичні інструменти'],
    ['industrial-business', 'bi-gear-wide-connected', 'https://images.unsplash.com/photo-1581091226825-a6a2a5aee158?w=400', 'Промышленность, станки и бизнес', 'Industrial & Business Equipment', 'სამრეწველო აღჭურვილობა', 'Промисловість та обладнання'],
    ['medical-optics', 'bi-hospital', 'https://images.unsplash.com/photo-1584308666744-24d5c474f2ae?w=400', 'Медицинские приборы и оптика', 'Medical Devices & Optics', 'სამედიცინო მოწყობილობები', 'Медичні прилади та оптика'],
    ['digital-software', 'bi-cloud-download', 'https://images.unsplash.com/photo-1555066931-4365d14bab8c?w=400', 'Цифровые товары, софт и ключи', 'Digital Goods, Software & Keys', 'ციფრული პროდუქტები და სოფტი', 'Цифрові товари та софт']
];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['install_db'])) {
    $host = trim($_POST['db_host'] ?? 'localhost');
    $name = trim($_POST['db_name'] ?? 'alicms');
    $user = trim($_POST['db_user'] ?? 'root');
    $pass = $_POST['db_pass'] ?? '';

    $adminEmail = trim($_POST['admin_email'] ?? '');
    $adminPass  = $_POST['admin_pass'] ?? '';
    $adminName  = trim($_POST['admin_name'] ?? 'Администратор');

    if (!filter_var($adminEmail, FILTER_VALIDATE_EMAIL)) {
        $error = 'Укажите корректный Email администратора.';
    } elseif (strlen($adminPass) < 6) {
        $error = 'Пароль администратора должен содержать минимум 6 символов.';
    } else {
        try {
            $pdo = new PDO("mysql:host=$host;charset=utf8mb4", $user, $pass, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION
            ]);
            $pdo->exec("CREATE DATABASE IF NOT EXISTS `$name` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            $pdo->exec("USE `$name`");

            $pdo->exec("
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    name VARCHAR(120) NOT NULL,
                    email VARCHAR(190) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    phone VARCHAR(60) DEFAULT '',
                    role ENUM('buyer','vendor','admin') DEFAULT 'buyer',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS settings (
                    setting_key VARCHAR(100) PRIMARY KEY,
                    setting_val TEXT NOT NULL
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS categories (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    slug VARCHAR(120) NOT NULL UNIQUE,
                    icon VARCHAR(64) DEFAULT 'bi-tag',
                    image_url VARCHAR(500) DEFAULT '',
                    title_ru VARCHAR(190) NOT NULL,
                    title_en VARCHAR(190) NOT NULL,
                    title_ka VARCHAR(190) NOT NULL,
                    title_uk VARCHAR(190) NOT NULL,
                    sort_order INT DEFAULT 0
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS products (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    category_id INT NOT NULL,
                    title TEXT NOT NULL,
                    title_ru VARCHAR(255) NOT NULL DEFAULT '',
                    title_en VARCHAR(255) NOT NULL DEFAULT '',
                    title_ka VARCHAR(255) NOT NULL DEFAULT '',
                    title_uk VARCHAR(255) NOT NULL DEFAULT '',
                    description_ru TEXT,
                    description_en TEXT,
                    description_ka TEXT,
                    description_uk TEXT,
                    price DECIMAL(10,2) NOT NULL,
                    stock_qty INT NOT NULL DEFAULT 25,
                    old_price DECIMAL(10,2) DEFAULT NULL,
                    rating DECIMAL(3,2) DEFAULT 4.85,
                    reviews_count INT DEFAULT 3,
                    sold_count INT DEFAULT 450,
                    image_url VARCHAR(500),
                    status ENUM('active','hidden') DEFAULT 'active',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_cat (category_id)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS product_reviews (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    product_id INT NOT NULL,
                    author_name VARCHAR(120) NOT NULL,
                    rating TINYINT NOT NULL DEFAULT 5,
                    comment TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_prod_rev (product_id)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS pages (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    slug VARCHAR(120) NOT NULL UNIQUE,
                    is_system TINYINT(1) DEFAULT 0,
                    show_in_menu TINYINT(1) DEFAULT 1,
                    title_ru VARCHAR(190) NOT NULL,
                    title_en VARCHAR(190) NOT NULL,
                    title_ka VARCHAR(190) NOT NULL,
                    title_uk VARCHAR(190) NOT NULL,
                    sort_order INT DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS page_blocks (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    page_id INT NOT NULL,
                    block_type ENUM('hero_banner','category_slider','category_menu','product_sort','search_bar','product_grid','rich_text','promo_cards','payment_info') NOT NULL,
                    col_width TINYINT NOT NULL DEFAULT 12,
                    side_pos ENUM('left','right') NOT NULL DEFAULT 'left',
                    title_ru VARCHAR(255) DEFAULT '',
                    title_en VARCHAR(255) DEFAULT '',
                    title_ka VARCHAR(255) DEFAULT '',
                    title_uk VARCHAR(255) DEFAULT '',
                    content_ru MEDIUMTEXT,
                    content_en MEDIUMTEXT,
                    content_ka MEDIUMTEXT,
                    content_uk MEDIUMTEXT,
                    config_json TEXT,
                    sort_order INT DEFAULT 0,
                    is_active TINYINT(1) DEFAULT 1,
                    INDEX idx_page (page_id)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS layout_blocks (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    area ENUM('header','footer') NOT NULL,
                    block_type ENUM('logo','search_bar','nav_menu','user_cart','socials','lang_theme','custom_text','contacts_pay','copyright') NOT NULL,
                    col_width TINYINT NOT NULL DEFAULT 4,
                    title_ru VARCHAR(255) DEFAULT '',
                    title_en VARCHAR(255) DEFAULT '',
                    title_ka VARCHAR(255) DEFAULT '',
                    title_uk VARCHAR(255) DEFAULT '',
                    content_ru TEXT,
                    content_en TEXT,
                    content_ka TEXT,
                    content_uk TEXT,
                    sort_order INT DEFAULT 0,
                    is_active TINYINT(1) DEFAULT 1,
                    INDEX idx_area (area)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS media_files (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    file_name VARCHAR(255) NOT NULL,
                    file_path VARCHAR(500) NOT NULL,
                    file_type VARCHAR(80) DEFAULT 'image',
                    file_size INT DEFAULT 0,
                    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS orders (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT DEFAULT NULL,
                    customer_name VARCHAR(190) NOT NULL,
                    customer_phone VARCHAR(80) NOT NULL,
                    delivery_address TEXT NOT NULL,
                    payment_method VARCHAR(80) NOT NULL,
                    payment_status ENUM('pending','paid','refunded') NOT NULL DEFAULT 'pending',
                    total_amount DECIMAL(10,2) NOT NULL,
                    paid_amount DECIMAL(10,2) NOT NULL DEFAULT 0.00,
                    items_json MEDIUMTEXT NOT NULL,
                    stock_deducted TINYINT(1) NOT NULL DEFAULT 1,
                    status ENUM('new','paid','shipping','completed') DEFAULT 'new',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS translation_cache (
                    hash_key CHAR(40) PRIMARY KEY,
                    target_lang VARCHAR(5) NOT NULL,
                    source_text MEDIUMTEXT NOT NULL,
                    translated_text MEDIUMTEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
                ) ENGINE=InnoDB;
            ");

            alicmsEnsureCoreSchema($pdo);

            $defaultSettings = [
                'grid_cols' => '4',
                'container_width' => '1320px',
                'site_name' => 'AliCMS',
                'color_theme' => 'ali-red',
                'header_height_px' => '132',
                'header_logo_url' => '',
                'header_logo_height' => '42',
                'header_topbar_enabled' => '1',
                'header_topbar_ru' => 'Защита покупателей • Быстрая доставка • Глобальный мультиязычный маркетплейс',
                'header_topbar_en' => 'Buyer Protection • Fast Delivery • Global Multilingual Marketplace',
                'header_topbar_ka' => 'მყიდველის დაცვა • სწრაფი მიწოდება • გლობალური მრავალენოვანი მარკეტპლეისი',
                'header_topbar_uk' => 'Захист покупців • Швидка доставка • Глобальний багатомовний маркетплейс',
                'header_phone' => '+995 32 2 00 00 00',
                'header_show_socials' => '1',
                'header_menu_page_ids' => '1,2,3',

                'footer_logo_url' => '',
                'footer_logo_height' => '44',
                'footer_about_ru' => 'AliCMS — современный мультиязычный маркетплейс с быстрой доставкой, безопасной оплатой TBC Bank, Bank of Georgia и поддержкой 24/7.',
                'footer_about_en' => 'AliCMS — modern multilingual marketplace with fast delivery, secure TBC Bank & Bank of Georgia payments, and 24/7 support.',
                'footer_about_ka' => 'AliCMS — თანამედროვე მრავალენოვანი მარკეტპლეისი სწრაფი მიწოდებით, TBC Bank და Bank of Georgia უსაფრთხო გადახდით.',
                'footer_about_uk' => 'AliCMS — сучасний багатомовний маркетплейс зі швидкою доставкою, безпечною оплатою TBC Bank, Bank of Georgia та підтримкою 24/7.',
                'footer_contacts_ru' => 'г. Тбилиси, пр. И. Чавчавадзе 37 | Тел: +995 32 2 00 00 00 | Email: support@alicms.ge',
                'footer_contacts_en' => '37 I. Chavchavadze Ave, Tbilisi | Tel: +995 32 2 00 00 00 | Email: support@alicms.ge',
                'footer_contacts_ka' => 'თბილისი, ი. ჭავჭავაძის გამზ. 37 | ტელ: +995 32 2 00 00 00 | Email: support@alicms.ge',
                'footer_contacts_uk' => 'м. Тбілісі, пр. І. Чавчавадзе 37 | Тел: +995 32 2 00 00 00 | Email: support@alicms.ge',
                'footer_copyright_ru' => '© 2026 AliCMS Marketplace. Все права защищены.',
                'footer_copyright_en' => '© 2026 AliCMS Marketplace. All rights reserved.',
                'footer_copyright_ka' => '© 2026 AliCMS Marketplace. ყველა უფლება დაცულია.',
                'footer_copyright_uk' => '© 2026 AliCMS Marketplace. Усі права захищено.',
                'footer_show_socials' => '1',
                'footer_show_payments' => '1',
                'social_links_json' => json_encode([
                    ['name' => 'Instagram', 'icon' => 'bi-instagram', 'url' => 'https://instagram.com', 'color' => '#E1306C'],
                    ['name' => 'Facebook', 'icon' => 'bi-facebook', 'url' => 'https://facebook.com', 'color' => '#1877F2'],
                    ['name' => 'Telegram', 'icon' => 'bi-telegram', 'url' => 'https://t.me', 'color' => '#26A5E4'],
                    ['name' => 'YouTube', 'icon' => 'bi-youtube', 'url' => 'https://youtube.com', 'color' => '#FF0000'],
                    ['name' => 'WhatsApp', 'icon' => 'bi-whatsapp', 'url' => 'https://wa.me/995322000000', 'color' => '#25D366']
                ], JSON_UNESCAPED_UNICODE),

                'pay_online_enabled' => '1',
                'pay_online_merchant' => 'MERCHANT-ONLINE-001',
                'pay_tbc_enabled' => '1',
                'pay_tbc_client_id' => 'TBC_CLIENT_ID_DEMO',
                'pay_tbc_iban' => 'GE29TB7700000123456789',
                'pay_bog_enabled' => '1',
                'pay_bog_client_id' => 'BOG_IPAY_CLIENT_DEMO',
                'pay_bog_iban' => 'GE64BG0000000987654321',
                'pay_transfer_enabled' => '1',
                'pay_transfer_details' => 'Получатель: LLC AliCMS Georgia | IBAN: GE29TB7700000123456789 (TBC) / GE64BG0000000987654321 (BOG) | Назначение: Оплата заказа #',
                'pay_cod_enabled' => '1',
                'pay_cod_note' => 'Оплата наличными или терминалом курьеру при получении товара.'
            ];
            $setStmt = $pdo->prepare("INSERT IGNORE INTO settings (setting_key, setting_val) VALUES (?, ?)");
            foreach ($defaultSettings as $k => $v) {
                $setStmt->execute([$k, $v]);
            }

            // 24 категории с изображениями
            $catStmt = $pdo->prepare("
                INSERT INTO categories (slug, icon, image_url, title_ru, title_en, title_ka, title_uk, sort_order)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    icon = VALUES(icon),
                    image_url = VALUES(image_url),
                    title_ru = VALUES(title_ru),
                    title_en = VALUES(title_en),
                    title_ka = VALUES(title_ka),
                    title_uk = VALUES(title_uk)
            ");
            $catIdMap = [];
            foreach ($DEFAULT_CATEGORIES as $idx => $c) {
                $catStmt->execute([$c[0], $c[1], $c[2], $c[3], $c[4], $c[5], $c[6], $idx + 1]);
                $idRow = $pdo->prepare("SELECT id FROM categories WHERE slug = ?");
                $idRow->execute([$c[0]]);
                $catIdMap[$idx + 1] = (int)$idRow->fetchColumn();
            }

            // 240 демо-товаров + стартовые отзывы с указателем рейтинга для каждого товара
            $countProd = (int)$pdo->query("SELECT COUNT(*) FROM products")->fetchColumn();
            if ($countProd === 0) {
                $catalogData = getDemoCatalogData();
                $pdo->beginTransaction();
                $prodStmt = $pdo->prepare("
                    INSERT INTO products (category_id, title, title_ru, title_en, title_ka, title_uk, description_ru, description_en, description_ka, description_uk, price, old_price, rating, reviews_count, sold_count, image_url)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ");
                $revStmt = $pdo->prepare("
                    INSERT INTO product_reviews (product_id, author_name, rating, comment)
                    VALUES (?, ?, ?, ?)
                ");
                $cacheStmt = $pdo->prepare("
                    REPLACE INTO translation_cache (hash_key, target_lang, source_text, translated_text)
                    VALUES (?, ?, ?, ?)
                ");

                $sampleReviews = [
                    ['Нино К.', 5, 'Отличное качество, быстрая доставка в Тбилиси, полностью соответствует описанию!'],
                    ['Алексей М.', 5, 'Заказывал с оплатой через TBC Bank — доставили на следующий день. Рекомендую!'],
                    ['Elena S.', 4, 'Good build quality and fast shipping. Packaging was very secure.'],
                ];

                foreach ($catalogData as $catIdx => $group) {
                    $realCatId = $catIdMap[$catIdx] ?? $catIdx;
                    $baseImg = $group['img'];
                    foreach ($group['items'] as $itemIdx => $item) {
                        $sourceIndex = ($catIdx + $itemIdx) % 4;
                        $sourceTitle = $item[$sourceIndex];
                        $avgRating = round((5 + 5 + 4) / 3, 2);
                        $sold = 120 + (($catIdx * 43 + $itemIdx * 89) % 4800);

                        $descRu = "Оригинальный товар «{$item[0]}». Официальная гарантия качества, проверка перед отправкой и быстрая доставка.";
                        $descEn = "Original item «{$item[1]}». Official quality warranty, pre-shipment inspection, and fast delivery.";
                        $descKa = "ორიგინალი პროდუქტი «{$item[2]}». ხარისხის ოფიციალური გარანტია და სწრაფი მიწოდება.";
                        $descUk = "Оригінальний товар «{$item[3]}». Офіційна гарантія якості, перевірка перед відправкою та швидка доставка.";

                        $prodStmt->execute([
                            $realCatId, $sourceTitle, $descRu, $descEn, $descKa, $descUk,
                            $item[4], $item[5], $avgRating, 3, $sold, $baseImg
                        ]);
                        $newPid = (int)$pdo->lastInsertId();

                        foreach ($sampleReviews as $sr) {
                            $revStmt->execute([$newPid, $sr[0], $sr[1], $sr[2]]);
                        }

                        $langMap = ['ru' => $item[0], 'en' => $item[1], 'ka' => $item[2], 'uk' => $item[3]];
                        foreach ($langMap as $tLang => $tText) {
                            $hash = sha1($tLang . '::' . $sourceTitle);
                            $cacheStmt->execute([$hash, $tLang, $sourceTitle, $tText]);
                        }
                    }
                }
                $pdo->commit();
            }

            // Страницы и блоки конструктора по умолчанию (включая блок строки поиска)
            $countPages = (int)$pdo->query("SELECT COUNT(*) FROM pages")->fetchColumn();
            if ($countPages === 0) {
                $pageIns = $pdo->prepare("
                    INSERT INTO pages (slug, is_system, show_in_menu, title_ru, title_en, title_ka, title_uk, sort_order)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ");
                $blockIns = $pdo->prepare("
                    INSERT INTO page_blocks (page_id, block_type, col_width, title_ru, title_en, title_ka, title_uk, content_ru, content_en, content_ka, content_uk, config_json, sort_order)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ");

                $pageIns->execute(['home', 1, 1, 'Главная', 'Home', 'მთავარი', 'Головна', 1]);
                $homeId = (int)$pdo->lastInsertId();

                $blockIns->execute([
                    $homeId, 'category_menu', 3,
                    'Категории',
                    'Categories',
                    'კატეგორიები',
                    'Категорії',
                    '', '', '', '',
                    json_encode([]),
                    1
                ]);

                $blockIns->execute([
                    $homeId, 'product_sort', 3,
                    'Сортировка товаров',
                    'Sort Products',
                    'პროდუქტების სორტირება',
                    'Сортування товарів',
                    '', '', '', '',
                    json_encode([]),
                    2
                ]);

                $blockIns->execute([
                    $homeId, 'hero_banner', 9,
                    'МЕГА РАСПРОДАЖА — СКИДКИ ДО 70%',
                    'MEGA SALE — UP TO 70% OFF',
                    'მეგა ფასდაკლება — 70%-მდე ფასდაკლება',
                    'МЕГА РОЗПРОДАЖ — ЗНИЖКИ ДО 70%',
                    'Тысячи товаров в 24 категориях с быстрой доставкой и оплатой картами TBC Bank, Bank of Georgia или при получении.',
                    'Thousands of items across 24 categories with fast delivery and payment via TBC Bank, Bank of Georgia cards, or Cash on Delivery.',
                    'ათასობით პროდუქტი 24 კატეგორიაში სწრაფი მიწოდებით და გადახდით TBC Bank, Bank of Georgia ბარათებით ან მიწოდებისას.',
                    'Тисячі товарів у 24 категоріях зі швидкою доставкою та оплатою картками TBC Bank, Bank of Georgia або при отриманні.',
                    json_encode(['badge' => 'HOT DEALS']),
                    1
                ]);

                $blockIns->execute([
                    $homeId, 'category_slider', 9,
                    'Популярные категории с фото',
                    'Popular Categories with Photos',
                    'პოპულარული კატეგორიები ფოტოებით',
                    'Популярні категорії з фото',
                    'Листайте все 24 категории маркетплейса',
                    'Browse all 24 marketplace categories',
                    'დაათვალიერეთ მარკეტპლეისის ყველა 24 კატეგორია',
                    'Гортайте всі 24 категорії маркетплейсу',
                    json_encode([]),
                    4
                ]);

                $blockIns->execute([
                    $homeId, 'product_grid', 9,
                    'Каталог товаров',
                    'Product Catalog',
                    'პროდუქტების კატალოგი',
                    'Каталог товарів',
                    '', '', '', '',
                    json_encode([]),
                    5
                ]);

                $pageIns->execute(['delivery-payment', 0, 1, 'Доставка и оплата', 'Delivery & Payment', 'მიწოდება და გადახდა', 'Доставка та оплата', 2]);
                $delivId = (int)$pdo->lastInsertId();
                $blockIns->execute([
                    $delivId, 'payment_info', 12,
                    'Способы оплаты и доставки по Грузии и всему миру',
                    'Payment & Delivery Methods in Georgia & Worldwide',
                    'გადახდისა და მიწოდების მეთოდები საქართველოსა და მსოფლიოში',
                    'Способи оплати та доставки по Грузії та всьому світу',
                    'Мы принимаем оплату онлайн банковскими картами Visa / Mastercard, через эквайринг TBC Bank и Bank of Georgia (BOG iPay), прямым банковским переводом по IBAN, а также наличными или картой курьеру при получении товара.',
                    'We accept online Visa / Mastercard payments, TBC Bank & Bank of Georgia (BOG iPay) acquiring, direct IBAN bank transfer, and Cash/Card on Delivery.',
                    'ჩვენ ვიღებთ ონლაინ გადახდებს Visa / Mastercard ბარათებით, TBC Bank და Bank of Georgia (BOG iPay) სისტემებით, პირდაპირი IBAN გადარიცხვით, ასევე კურიერთან მიწოდებისას.',
                    'Ми приймаємо оплату онлайн банківськими картками Visa / Mastercard, через еквайринг TBC Bank та Bank of Georgia (BOG iPay), прямим переказом за IBAN, а також при отриманні товару.',
                    json_encode([]),
                    1
                ]);

                $pageIns->execute(['about', 0, 1, 'О компании', 'About Us', 'ჩვენს შესახებ', 'Про компанію', 3]);
                $aboutId = (int)$pdo->lastInsertId();
                $blockIns->execute([
                    $aboutId, 'rich_text', 12,
                    'Международный маркетплейс нового поколения',
                    'Next-Generation International Marketplace',
                    'ახალი თაობის საერთაშორისო მარკეტპლეისი',
                    'Міжнародний маркетплейс нового покоління',
                    'Платформа объединяет 24 товарных направления, мгновенный автоматический перевод всех описаний на русский, английский, грузинский и украинский языки.',
                    'The platform unites 24 product categories and instant automatic translation into Russian, English, Georgian and Ukrainian.',
                    'პლატფორმა აერთიანებს 24 სასაქონლო მიმართულებას და ავტომატურ თარგმანს 4 ენაზე.',
                    'Платформа об’єднує 24 товарні напрямки та миттєвий переклад 4 мовами.',
                    json_encode([]),
                    1
                ]);
            }

            // Блоки конструктора Шапки (Header) и Подвала (Footer) с настраиваемой шириной колонок (1–12)
            $countLayout = (int)$pdo->query("SELECT COUNT(*) FROM layout_blocks")->fetchColumn();
            if ($countLayout === 0) {
                $lbIns = $pdo->prepare("
                    INSERT INTO layout_blocks (area, block_type, col_width, title_ru, title_en, title_ka, title_uk, content_ru, content_en, content_ka, content_uk, sort_order, is_active)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ");
                // Шапка сайта (12-колоночная адаптивная сетка)
                $lbIns->execute(['header', 'logo', 3, 'Логотип', 'Logo', 'ლოგო', 'Логотип', '', '', '', '', 1]);
                $lbIns->execute(['header', 'search_bar', 5, 'Поиск товаров', 'Product Search', 'ძიება', 'Пошук товарів', '', '', '', '', 2]);
                $lbIns->execute(['header', 'user_cart', 4, 'Корзина и кабинет', 'Cart & Account', 'კალათა და კაბინეტი', 'Кошик і кабінет', '', '', '', '', 3]);
                $lbIns->execute(['header', 'nav_menu', 9, 'Главное меню', 'Main Menu', 'მთავარი მენიუ', 'Головне меню', '', '', '', '', 4]);
                $lbIns->execute(['header', 'socials', 3, 'Соцсети', 'Socials', 'სოცქსელები', 'Соцмережі', '', '', '', '', 5]);

                // Подвал сайта
                $lbIns->execute(['footer', 'logo', 4, 'О магазине', 'About Store', 'მაღაზიის შესახებ', 'Про магазин', '', '', '', '', 1]);
                $lbIns->execute(['footer', 'nav_menu', 3, 'Страницы', 'Pages', 'გვერდები', 'Сторінки', '', '', '', '', 2]);
                $lbIns->execute(['footer', 'contacts_pay', 5, 'Контакты и оплата', 'Contacts & Payment', 'კონტაქტები და გადახდა', 'Контакти та оплата', '', '', '', '', 3]);
            }

            $uploadDir = __DIR__ . '/uploads';
            if (!is_dir($uploadDir)) {
                @mkdir($uploadDir, 0775, true);
            }

            $hash = password_hash($adminPass, PASSWORD_DEFAULT);
            $stmt = $pdo->prepare("
                INSERT INTO users (name, email, password_hash, role)
                VALUES (?, ?, ?, 'admin')
                ON DUPLICATE KEY UPDATE name = VALUES(name), password_hash = VALUES(password_hash), role = 'admin'
            ");
            $stmt->execute([$adminName, $adminEmail, $hash]);

            // Инициализация схемы безопасности и генерация резервного мастер-ключа администратора (v5.8.3)
            alicmsEnsureCoreSchema($pdo);
            $initSettings = [];
            foreach ($pdo->query("SELECT setting_key, setting_val FROM settings") as $sRow) {
                $initSettings[$sRow['setting_key']] = $sRow['setting_val'];
            }
            $generatedMasterKey = alicmsEnsureMasterRecoveryKey($pdo, $initSettings);

            $cfg = "<?php
"
                 . "define('DB_HOST', " . var_export($host, true) . ");
"
                 . "define('DB_NAME', " . var_export($name, true) . ");
"
                 . "define('DB_USER', " . var_export($user, true) . ");
"
                 . "define('DB_PASS', " . var_export($pass, true) . ");
"
                 . "define('ALICMS_VERSION', '5.8.3');
";
            file_put_contents(__DIR__ . '/config.php', $cfg);

            $success = true;
        } catch (Throwable $e) {
            if (isset($pdo) && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            $error = 'Ошибка подключения или установки БД: ' . htmlspecialchars($e->getMessage());
        }
    }
}
?>
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Установка AliCMS v5.8.3 на сервер</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css" rel="stylesheet">
</head>
<body class="bg-light py-5">
<div class="container" style="max-width: 660px;">
  <div class="card border-0 shadow-lg rounded-4">
    <div class="card-body p-4 p-md-5">
      <div class="d-flex justify-content-between align-items-center mb-2">
        <h3 class="fw-bold mb-0"><span class="text-danger">Ali</span>CMS <span class="badge bg-dark fs-6">v5.8.3</span></h3>
        <span class="badge bg-danger-subtle text-danger">Enterprise Installer</span>
      </div>
      <p class="text-muted small mb-4">Установка CMS с полной карточкой товара, отзывами и рейтингом, кабинетом и регистрацией покупателя, блочным конструктором шапки/подвала с изменением размеров блоков и высоты шапки, блоком строки поиска и оплатой TBC / Bank of Georgia.</p>

      <?php if ($error): ?>
        <div class="alert alert-danger"><i class="bi bi-exclamation-triangle-fill"></i> <?= $error ?></div>
      <?php endif; ?>

      <?php if ($success): ?>
        <div class="alert alert-success border-0 shadow-sm">
          <h5 class="fw-bold"><i class="bi bi-check-circle-fill"></i> AliCMS v5.8.3 успешно установлена!</h5>
          <ul class="small mb-3">
            <li>Загружены <strong>24 категории</strong>, <strong>240 товаров</strong> и <strong>720 отзывов с рейтингом</strong></li>
            <li>Настроены блоки шапки и подвала с регулировкой ширины (1–12 кол.) и высоты шапки</li>
            <li>Создана страница входа и регистрации покупателей (<code>?view=account</code>)</li>
            <li>Активирована система восстановления паролей (Email / SMTP) и резервный мастер-ключ администратора</li>
          </ul>
          <?php if (!empty($generatedMasterKey)): ?>
            <div class="alert alert-warning border-warning shadow-sm mb-3">
              <div class="fw-bold text-dark mb-1"><i class="bi bi-key-fill text-danger"></i> Резервный мастер-ключ администратора (сохраните его сейчас!):</div>
              <div class="small text-dark mb-2">Этот ключ показывается <strong>один раз</strong>. Он позволит сбросить пароль администратора на странице входа <code>admin.php</code>, если почта на сервере не настроена.</div>
              <div class="input-group input-group-sm">
                <input type="text" id="masterKeyBox" class="form-control font-monospace fw-bold bg-white text-dark" value="<?= htmlspecialchars($generatedMasterKey) ?>" readonly>
                <button type="button" class="btn btn-dark fw-bold" onclick="navigator.clipboard?.writeText(document.getElementById('masterKeyBox').value);this.textContent='Скопировано!';">Копировать</button>
              </div>
            </div>
          <?php endif; ?>
          <p class="small text-danger fw-semibold mb-3">Удалите файл <code>install.php</code> с сервера после входа в панель управления.</p>
          <div class="d-flex flex-wrap gap-2">
            <a href="admin.php" class="btn btn-danger fw-bold rounded-pill px-4"><i class="bi bi-shield-lock-fill"></i> Перейти в панель администратора</a>
            <a href="index.php" class="btn btn-outline-dark rounded-pill px-4"><i class="bi bi-shop"></i> Открыть витрину</a>
          </div>
        </div>
      <?php else: ?>
        <form method="post">
          <h6 class="fw-bold text-uppercase text-muted small mb-3">1. Подключение к MySQL / MariaDB</h6>
          <div class="row g-2 mb-3">
            <div class="col-md-6"><label class="form-label small">Хост БД</label><input name="db_host" class="form-control" value="localhost" required></div>
            <div class="col-md-6"><label class="form-label small">Имя базы данных</label><input name="db_name" class="form-control" value="alicms" required></div>
            <div class="col-md-6"><label class="form-label small">Пользователь БД</label><input name="db_user" class="form-control" value="root" required></div>
            <div class="col-md-6"><label class="form-label small">Пароль БД</label><input type="password" name="db_pass" class="form-control"></div>
          </div>

          <h6 class="fw-bold text-uppercase text-muted small mb-3 mt-4">2. Учётная запись Администратора (вход через admin.php)</h6>
          <div class="mb-2"><label class="form-label small">Имя администратора</label><input name="admin_name" class="form-control" value="Главный Администратор" required></div>
          <div class="mb-2"><label class="form-label small">Email администратора</label><input type="email" name="admin_email" class="form-control" placeholder="admin@yourdomain.com" required></div>
          <div class="mb-4"><label class="form-label small">Пароль администратора (минимум 6 символов)</label><input type="password" name="admin_pass" class="form-control" required></div>

          <button type="submit" name="install_db" class="btn btn-danger w-100 py-2 fw-bold rounded-pill">
            <i class="bi bi-rocket-takeoff-fill"></i> Установить AliCMS v5.8.3 на сервер
          </button>
        </form>
      <?php endif; ?>
    </div>
  </div>
</div>
</body>
</html>
