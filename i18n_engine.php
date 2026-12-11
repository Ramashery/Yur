<?php
// i18n_engine.php — Полный движок локализации всего контента AliCMS v5.8.1 (RU, EN, KA, UK)
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

$ALL_LANG_META = [
    'ru' => ['code' => 'RU', 'name' => 'Русский', 'flag' => '🇷🇺'],
    'en' => ['code' => 'EN', 'name' => 'English', 'flag' => '🇬🇧'],
    'ka' => ['code' => 'KA', 'name' => 'ქართული', 'flag' => '🇬🇪'],
    'uk' => ['code' => 'UK', 'name' => 'Українська', 'flag' => '🇺🇦'],
];
$SUPPORTED_LANGS = array_keys($ALL_LANG_META);
if (isset($_GET['lang']) && in_array($_GET['lang'], $SUPPORTED_LANGS, true)) {
    $_SESSION['lang'] = $_GET['lang'];
}
$CURRENT_LANG = $_SESSION['lang'] ?? 'ru';

$UI_DICT = [
    // Общие элементы и навигация
    'Главная' => ['en' => 'Home', 'ka' => 'მთავარი', 'uk' => 'Головна'],
    'Каталог товаров' => ['en' => 'Product Catalog', 'ka' => 'პროდუქტების კატალოგი', 'uk' => 'Каталог товарів'],
    'Страницы' => ['en' => 'Pages', 'ka' => 'გვერდები', 'uk' => 'Сторінки'],
    'Корзина' => ['en' => 'Cart', 'ka' => 'კალათა', 'uk' => 'Кошик'],
    'Оформление заказа' => ['en' => 'Checkout', 'ka' => 'შეკვეთის გაფორმება', 'uk' => 'Оформлення замовлення'],
    'Админка' => ['en' => 'Admin Panel', 'ka' => 'ადმინ-პანელი', 'uk' => 'Адмінка'],
    'Витрина' => ['en' => 'Storefront', 'ka' => 'ვიტრინა', 'uk' => 'Вітриნა'],
    'Выйти' => ['en' => 'Logout', 'ka' => 'გასვლა', 'uk' => 'Вийти'],
    'Вход для администратора' => ['en' => 'Administrator Login', 'ka' => 'ადმინისტრატორის შესვლა', 'uk' => 'Вхід для адміністратора'],
    'Панель администратора' => ['en' => 'Admin Panel', 'ka' => 'ადმინისტრატორის პანელი', 'uk' => 'Панель адміністратора'],
    'Вход только для администратора системы' => ['en' => 'System Administrator Login Only', 'ka' => 'შესვლა მხოლოდ სისტემის ადმინისტრატორისთვის', 'uk' => 'Вхід лише для адміністратора системи'],
    'Email администратора' => ['en' => 'Administrator Email', 'ka' => 'ადმინისტრატორის ელ-ფოსტა', 'uk' => 'Email адміністратора'],
    'Пароль' => ['en' => 'Password', 'ka' => 'პაროლი', 'uk' => 'Пароль'],
    'Войти в панель управления' => ['en' => 'Sign in to Dashboard', 'ka' => 'მართვის პანელში შესვლა', 'uk' => 'Увійти в панель керування'],
    'Вернуться на витрину магазина' => ['en' => 'Back to Storefront', 'ka' => 'მაღაზიის ვიტრინაზე დაბრუნება', 'uk' => 'Повернутися на вітрину магазину'],
    'Неверный логин или пароль администратора.' => ['en' => 'Invalid administrator email or password.', 'ka' => 'არასწორი ადმინისტრატორის ელ-ფოსტა ან პაროლი.', 'uk' => 'Невірний логін або пароль адміністратора.'],
    'Ошибка безопасности CSRF. Обновите страницу.' => ['en' => 'CSRF security error. Please refresh the page.', 'ka' => 'CSRF უსაფრთხოების შეცდომა. განაახლეთ გვერდი.', 'uk' => 'Помилка безпеки CSRF. Оновіть сторінку.'],
    'Слишком много неудачных попыток. Повторите позже.' => ['en' => 'Too many failed attempts. Try again later.', 'ka' => 'ძალიან ბევრი წარუმატებელი მცდელობა. სცადეთ მოგვიანებით.', 'uk' => 'Забагато невдалих спроб. Спробуйте пізніше.'],
    'Добро пожаловать' => ['en' => 'Welcome', 'ka' => 'კეთილი იყოს თქვენი მობრძანება', 'uk' => 'Ласкаво просимо'],
    'Автоперевод контента активен' => ['en' => 'Auto content translation active', 'ka' => 'კონტენტის ავტომატური თარგმანი აქტიურია', 'uk' => 'Автопереклад контенту активний'],

    // Категории и товары
    'Все категории' => ['en' => 'All Categories', 'ka' => 'ყველა კატეგორია', 'uk' => 'Усі категорії'],
    'Категории' => ['en' => 'Categories', 'ka' => 'კატეგორიები', 'uk' => 'Категорії'],
    'В корзину' => ['en' => 'Add to Cart', 'ka' => 'კალათაში დამატება', 'uk' => 'До кошика'],
    'Карточек в строке (0–7):' => ['en' => 'Cards per row (0–7):', 'ka' => 'ბარათები მწკრივში (0–7):', 'uk' => 'Карток у рядку (0–7):'],
    'Ширина контента:' => ['en' => 'Content width:', 'ka' => 'კონტენტის სიგანე:', 'uk' => 'Ширина контенту:'],
    'Цветовая тема:' => ['en' => 'Color theme:', 'ka' => 'ფერის თემა:', 'uk' => 'Кольорова тема:'],
    'Найдено товаров:' => ['en' => 'Products found:', 'ka' => 'ნაპოვნია პროდუქტი:', 'uk' => 'Знайдено товарів:'],
    'Шапка и подвал' => ['en' => 'Header & Footer', 'ka' => 'ჰედერი და ფუტერი', 'uk' => 'Шапка та підвал'],
    'Конструктор шапки и подвала' => ['en' => 'Header & Footer Builder', 'ka' => 'ჰედერისა და ფუტერის კონსტრუქტორი', 'uk' => 'Конструктор шапки та підвалу'],
    'Логотип сайта' => ['en' => 'Site Logo', 'ka' => 'საიტის ლოგო', 'uk' => 'Логотип сайту'],
    'Социальные сети' => ['en' => 'Social Networks', 'ka' => 'სოციალური ქსელები', 'uk' => 'Соціальні мережі'],
    'Мы в социальных сетях' => ['en' => 'Follow Us on Social Media', 'ka' => 'გამოგვყევით სოციალურ ქსელებში', 'uk' => 'Ми в соціальних мережах'],
    'Все права защищены.' => ['en' => 'All rights reserved.', 'ka' => 'ყველა უფლება დაცულია.', 'uk' => 'Усі права захищено.'],
    'Вход / Регистрация' => ['en' => 'Sign In / Register', 'ka' => 'შესვლა / რეგისტრაცია', 'uk' => 'Вхід / Реєстрація'],
    'Валюта / Регион' => ['en' => 'Currency / Region', 'ka' => 'ვალუტა / რეგიონი', 'uk' => 'Валюта / Регіон'],
    'Грузия' => ['en' => 'Georgia', 'ka' => 'საქართველო', 'uk' => 'Грузія'],
    'США / Мир' => ['en' => 'USA / Global', 'ka' => 'აშშ / მსოფლიო', 'uk' => 'США / Світ'],
    'Европа' => ['en' => 'Europe', 'ka' => 'ევროპა', 'uk' => 'Європа'],
    'Россия' => ['en' => 'Russia', 'ka' => 'რუსეთი', 'uk' => 'Росія'],
    'Украина' => ['en' => 'Ukraine', 'ka' => 'უკრაინა', 'uk' => 'Україна'],
    'Цена в GEL' => ['en' => 'Price in GEL', 'ka' => 'ფასი GEL-ში', 'uk' => 'Ціна в GEL'],
    'Личный кабинет' => ['en' => 'My Account', 'ka' => 'პირადი კაბინეტი', 'uk' => 'Особистий кабінет'],
    'Регистрация покупателя' => ['en' => 'Customer Registration', 'ka' => 'მყიდველის რეგისტრაცია', 'uk' => 'Реєстрація покупця'],
    'Вход для покупателей' => ['en' => 'Customer Login', 'ka' => 'მყიდველის შესვლა', 'uk' => 'Вхід для покупців'],
    'Зарегистрироваться' => ['en' => 'Create Account', 'ka' => 'რეგისტრაცია', 'uk' => 'Зареєструватися'],
    'Войти' => ['en' => 'Sign In', 'ka' => 'შესვლა', 'uk' => 'Увійти'],
    'Отзывы покупателей' => ['en' => 'Customer Reviews', 'ka' => 'მყიდველთა შეფასებები', 'uk' => 'Відгуки покупців'],
    'Оставить отзыв' => ['en' => 'Write a Review', 'ka' => 'შეფასების დატოვება', 'uk' => 'Залишити відгук'],
    'Оценка (1–5)' => ['en' => 'Rating (1–5)', 'ka' => 'შეფასება (1–5)', 'uk' => 'Оцінка (1–5)'],
    'Ваш отзыв о товаре' => ['en' => 'Your review of the product', 'ka' => 'თქვენი შეფასება პროდუქტზე', 'uk' => 'Ваш відгук про товар'],
    'Отправить отзыв' => ['en' => 'Submit Review', 'ka' => 'შეფასების გაგზავნა', 'uk' => 'Надіслати відгук'],
    'Общий рейтинг товара' => ['en' => 'Overall Product Rating', 'ka' => 'პროდუქტის საერთო რეიტინგი', 'uk' => 'Загальний рейтинг товару'],
    'Сортировка товаров' => ['en' => 'Sort Products', 'ka' => 'სორტირება', 'uk' => 'Сортування товарів'],
    'По популярности (хиты продаж)' => ['en' => 'By Popularity (Best Sellers)', 'ka' => 'პოპულარობით (ჰიტები)', 'uk' => 'За популярністю (хіти)'],
    'По новизне (сначала новые)' => ['en' => 'Newest Arrivals First', 'ka' => 'სიახლით (ჯერ ახლები)', 'uk' => 'За новизною (спочатку нові)'],
    'По цене: сначала дешевле' => ['en' => 'Price: Low to High', 'ka' => 'ფასით: ჯერ იაფი', 'uk' => 'За ціною: від дешевших'],
    'По цене: сначала дороже' => ['en' => 'Price: High to Low', 'ka' => 'ფასით: ჯერ ძვირი', 'uk' => 'За ціною: від дорожчих'],
    'По высокому рейтингу' => ['en' => 'Highest Customer Rating', 'ka' => 'მაღალი რეიტინგით', 'uk' => 'За високим рейтингом'],
    'По размеру скидки' => ['en' => 'Biggest Discount', 'ka' => 'ფასდაკლების მიხედვით', 'uk' => 'За розміром знижки'],
    'Описание товара' => ['en' => 'Product Description', 'ka' => 'პროდუქტის აღწერა', 'uk' => 'Опис товару'],
    'Характеристики' => ['en' => 'Specifications', 'ka' => 'მახასიათებლები', 'uk' => 'Характеристики'],
    'Мои заказы' => ['en' => 'My Orders', 'ka' => 'ჩემი შეკვეთები', 'uk' => 'Мої замовлення'],
    'Регистрация прошла успешно! Добро пожаловать.' => ['en' => 'Registration successful! Welcome.', 'ka' => 'რეგისტრაცია წარმატებით დასრულდა! კეთილი იყოს თქვენი მობრძანება.', 'uk' => 'Реєстрація пройшла успішно! Ласкаво просимо.'],
    'Спасибо! Ваш отзыв опубликован и рейтинг товара обновлён.' => ['en' => 'Thank you! Your review has been published and product rating updated.', 'ka' => 'გმადლობთ! თქვენი შეფასება გამოქვეყნდა და რეიტინგი განახლდა.', 'uk' => 'Дякуємо! Ваш відгук опубліковано, а рейтинг товару оновлено.'],
    'Страница' => ['en' => 'Page', 'ka' => 'გვერდი', 'uk' => 'Сторінка'],
    'из' => ['en' => 'of', 'ka' => '-დან', 'uk' => 'з'],
    'Искать товары, бренды, категории...' => ['en' => 'Search products, brands, categories...', 'ka' => 'პროდუქტების, ბრენდების, კატეგორიების ძიება...', 'uk' => 'Шукати товари, бренди, категорії...'],
    'Защита покупателей • Быстрая доставка • Глобальный мультиязычный маркетплейс' => [
        'en' => 'Buyer Protection • Fast Delivery • Global Multilingual Marketplace',
        'ka' => 'მყიდველის დაცვა • სწრაფი მიწოდება • გლობალური მრავალენოვანი მარკეტპლეისი',
        'uk' => 'Захист покупців • Швидка доставка • Глобальний багатомовний маркетплейс'
    ],

    // Оплата и заказы
    'Способ оплаты' => ['en' => 'Payment Method', 'ka' => 'გადახდის მეთოდი', 'uk' => 'Спосіб оплати'],
    'Оплата онлайн банковской картой' => ['en' => 'Online Bank Card Payment', 'ka' => 'ონლაინ გადახდა საბანკო ბარათით', 'uk' => 'Оплата онлайн банківською карткою'],
    'Картой TBC Bank (онлайн эквайринг)' => ['en' => 'TBC Bank Card (Online Acquiring)', 'ka' => 'TBC Bank ბარათით (ონლაინ გადახდა)', 'uk' => 'Карткою TBC Bank (онлайн еквайринг)'],
    'Картой Bank of Georgia (BOG iPay)' => ['en' => 'Bank of Georgia Card (BOG iPay)', 'ka' => 'Bank of Georgia ბარათით (BOG iPay)', 'uk' => 'Карткою Bank of Georgia (BOG iPay)'],
    'Прямой банковский перевод (IBAN)' => ['en' => 'Direct Bank Transfer (IBAN)', 'ka' => 'პირდაპირი საბანკო გადარიცხვა (IBAN)', 'uk' => 'Прямий банківський переказ (IBAN)'],
    'Оплата при получении товара (наложенный платёж / курьеру)' => [
        'en' => 'Cash / Card on Delivery (COD)',
        'ka' => 'გადახდა მიწოდებისას (კურიერთან)',
        'uk' => 'Оплата при отриманні товару (післяплата)'
    ],
    'Ваше имя и фамилия' => ['en' => 'Full Name', 'ka' => 'სახელი და გვარი', 'uk' => 'Ваше ім’я та прізвище'],
    'Телефон' => ['en' => 'Phone Number', 'ka' => 'ტელეფონის ნომერი', 'uk' => 'Телефон'],
    'Адрес доставки' => ['en' => 'Delivery Address', 'ka' => 'მიწოდების მისამართი', 'uk' => 'Адреса доставки'],
    'Подтвердить заказ' => ['en' => 'Place Order', 'ka' => 'შეკვეთის დადასტურება', 'uk' => 'Підтвердити замовлення'],
    'Ваша корзина пуста' => ['en' => 'Your cart is empty', 'ka' => 'თქვენი კალათა ცარიელია', 'uk' => 'Ваш кошик порожній'],
    'Итого к оплате:' => ['en' => 'Total Amount:', 'ka' => 'სულ გადასახდელი:', 'uk' => 'Разом до сплати:'],
    'Очистить корзину' => ['en' => 'Clear Cart', 'ka' => 'კალათის გასუფთავება', 'uk' => 'Очистити кошик'],
    'Заказ успешно оформлен!' => ['en' => 'Order placed successfully!', 'ka' => 'შეკვეთა წარმატებით გაფორმდა!', 'uk' => 'Замовлення успішно оформлено!'],

    // Админ-панель: вкладки и конструктор
    'Конструктор страниц' => ['en' => 'Visual Builder', 'ka' => 'ვიზუალური კონსტრუქტორი', 'uk' => 'Візуальний конструктор'],
    'Визуальный конструктор' => ['en' => 'Visual Builder', 'ka' => 'ვიზუალური კონსტრუქტორი', 'uk' => 'Візуальний конструктор'],
    'Страницы сайта' => ['en' => 'Site Pages', 'ka' => 'საიტის გვერდები', 'uk' => 'Сторінки сайту'],
    'Каталог и категории' => ['en' => 'Catalog & Categories', 'ka' => 'კატალოგი და კატეგორიები', 'uk' => 'Каталог і категорії'],
    'Медиафайлы' => ['en' => 'Media Library', 'ka' => 'მედია ფაილები', 'uk' => 'Медіафайли'],
    'Настройки оплаты' => ['en' => 'Payment Settings', 'ka' => 'გადახდის პარამეტრები', 'uk' => 'Налаштування оплати'],
    'Дизайн и темы' => ['en' => 'Design & Themes', 'ka' => 'დიზაინი და თემები', 'uk' => 'Дизайн і теми'],
    'Заказы' => ['en' => 'Orders', 'ka' => 'შეკვეთები', 'uk' => 'Замовлення'],
    'Безопасность' => ['en' => 'Security', 'ka' => 'უსაფრთხოება', 'uk' => 'Безпека'],
    'В наличии' => ['en' => 'In Stock', 'ka' => 'მარაგშია', 'uk' => 'В наявності'],
    'Нет в наличии' => ['en' => 'Out of Stock', 'ka' => 'არ არის მარაგში', 'uk' => 'Немає в наявності'],
    'Продано' => ['en' => 'Sold', 'ka' => 'გაყიდულია', 'uk' => 'Продано'],
    'Создать новую страницу' => ['en' => 'Create New Page', 'ka' => 'ახალი გვერდის შექმნა', 'uk' => 'Створити нову сторінку'],
    'Добавить блок' => ['en' => 'Add Block', 'ka' => 'ბლოკის დამატება', 'uk' => 'Додати блок'],
    'Сохранить изменения' => ['en' => 'Save Changes', 'ka' => 'ცვლილებების შენახვა', 'uk' => 'Зберегти зміни'],
    'Загрузить файл' => ['en' => 'Upload File', 'ka' => 'ფაილის ატვირთვა', 'uk' => 'Завантажити файл'],
    'Удалить' => ['en' => 'Delete', 'ka' => 'წაშლა', 'uk' => 'Видалити'],
];

function t(string $text, ?string $targetLang = null, ?PDO $pdo = null): string {
    global $CURRENT_LANG, $UI_DICT;
    $lang = $targetLang ?? $CURRENT_LANG;
    $text = trim($text);
    if ($text === '') {
        return '';
    }

    if (isset($UI_DICT[$text])) {
        return $lang === 'ru' ? $text : ($UI_DICT[$text][$lang] ?? $text);
    }
    foreach ($UI_DICT as $ruKey => $map) {
        if (in_array($text, $map, true)) {
            return $lang === 'ru' ? $ruKey : ($map[$lang] ?? $text);
        }
    }

    $hash = sha1($lang . '::' . $text);
    if ($pdo instanceof PDO) {
        try {
            $stmt = $pdo->prepare("SELECT translated_text FROM translation_cache WHERE hash_key = ? LIMIT 1");
            $stmt->execute([$hash]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($row && !empty($row['translated_text'])) {
                return $row['translated_text'];
            }
        } catch (Throwable $e) {}
    }

    $cacheDir = __DIR__ . '/cache_i18n';
    if (!is_dir($cacheDir)) {
        @mkdir($cacheDir, 0775, true);
    }
    $cacheFile = "$cacheDir/$hash.txt";
    if (file_exists($cacheFile)) {
        return file_get_contents($cacheFile);
    }

    $url = 'https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl='
         . urlencode($lang) . '&dt=t&q=' . urlencode($text);

    $ctx = stream_context_create(['http' => ['timeout' => 3, 'user_agent' => 'AliCMS/5.8.1']]);
    $raw = @file_get_contents($url, false, $ctx);
    if ($raw !== false) {
        $json = json_decode($raw, true);
        if (!empty($json[0]) && is_array($json[0])) {
            $translated = '';
            foreach ($json[0] as $part) {
                if (isset($part[0])) {
                    $translated .= $part[0];
                }
            }
            if ($translated !== '') {
                @file_put_contents($cacheFile, $translated);
                if ($pdo instanceof PDO) {
                    try {
                        $ins = $pdo->prepare("REPLACE INTO translation_cache (hash_key, target_lang, source_text, translated_text) VALUES (?, ?, ?, ?)");
                        $ins->execute([$hash, $lang, $text, $translated]);
                    } catch (Throwable $e) {}
                }
                return $translated;
            }
        }
    }

    return $text;
}

// Получить локализованное поле массива (например title_ru / title_en / title_ka / title_uk) с фоллбэком и автопереводом
function tField(array $row, string $baseField, ?string $lang = null, ?PDO $pdo = null): string {
    global $CURRENT_LANG;
    $target = $lang ?? $CURRENT_LANG;
    $col = $baseField . '_' . $target;
    if (!empty($row[$col])) {
        return (string)$row[$col];
    }
    foreach (['ru', 'en', 'ka', 'uk'] as $fallbackLang) {
        $fbCol = $baseField . '_' . $fallbackLang;
        if (!empty($row[$fbCol])) {
            return t((string)$row[$fbCol], $target, $pdo);
        }
    }
    return '';
}
