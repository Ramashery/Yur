<?php
function getColorThemes(array $settings = []): array {
    $customPrimary = $settings['custom_primary'] ?? '#ff4747';
    $customSecondary = $settings['custom_secondary'] ?? '#ff6a00';
    $customAccent = $settings['custom_accent'] ?? '#ffd000';
    $customBg = $settings['custom_bg'] ?? '#f4f4f4';
    $customSurface = $settings['custom_surface'] ?? '#ffffff';
    $customTopbar = $settings['custom_topbar'] ?? '#191919';
    $customText = $settings['custom_text'] ?? '#191919';

    return [
        'ali-red' => [
            'name' => 'AliExpress Classic (Красно-оранжевый)',
            'primary' => '#ff4747', 'secondary' => '#ff6a00', 'accent' => '#ffd000',
            'bg' => '#f4f4f4', 'surface' => '#ffffff', 'topbar' => '#191919', 'text' => '#191919',
            'hero_grad' => 'linear-gradient(135deg, #ff4747 0%, #ff8800 100%)'
        ],
        'tbc-blue' => [
            'name' => 'TBC Ocean Blue (Сине-голубой)',
            'primary' => '#00a3e0', 'secondary' => '#005eb8', 'accent' => '#00d1b2',
            'bg' => '#f0f5fa', 'surface' => '#ffffff', 'topbar' => '#0a2540', 'text' => '#0f172a',
            'hero_grad' => 'linear-gradient(135deg, #005eb8 0%, #00a3e0 100%)'
        ],
        'bog-orange' => [
            'name' => 'BOG Terracotta & Gold (Янтарно-графитовый)',
            'primary' => '#ff6000', 'secondary' => '#d9480f', 'accent' => '#fcc419',
            'bg' => '#f7f5f2', 'surface' => '#ffffff', 'topbar' => '#212529', 'text' => '#212529',
            'hero_grad' => 'linear-gradient(135deg, #212529 0%, #ff6000 100%)'
        ],
        'emerald-mint' => [
            'name' => 'Emerald Market (Изумрудно-зелёный)',
            'primary' => '#0ca678', 'secondary' => '#087f5b', 'accent' => '#fcc419',
            'bg' => '#f2f8f5', 'surface' => '#ffffff', 'topbar' => '#0b3d2e', 'text' => '#142921',
            'hero_grad' => 'linear-gradient(135deg, #087f5b 0%, #20c997 100%)'
        ],
        'royal-violet' => [
            'name' => 'Royal Indigo (Фиолетово-пурпурный)',
            'primary' => '#7048e8', 'secondary' => '#5f3dc4', 'accent' => '#ff922b',
            'bg' => '#f5f3ff', 'surface' => '#ffffff', 'topbar' => '#1e1b4b', 'text' => '#1e1b4b',
            'hero_grad' => 'linear-gradient(135deg, #4c1d95 0%, #7c3aed 100%)'
        ],
        'warm-sand' => [
            'name' => 'Warm Amber & Bronze (Коричнево-золотой)',
            'primary' => '#b45309', 'secondary' => '#92400e', 'accent' => '#f59e0b',
            'bg' => '#faf6f0', 'surface' => '#ffffff', 'topbar' => '#292118', 'text' => '#292118',
            'hero_grad' => 'linear-gradient(135deg, #78350f 0%, #d97706 100%)'
        ],
        'midnight-pro' => [
            'name' => 'Midnight Graphite (Тёмный контрастный)',
            'primary' => '#f43f5e', 'secondary' => '#e11d48', 'accent' => '#fbbf24',
            'bg' => '#111827', 'surface' => '#1f2937', 'topbar' => '#030712', 'text' => '#f9fafb',
            'hero_grad' => 'linear-gradient(135deg, #1f2937 0%, #e11d48 100%)'
        ],
        'custom' => [
            'name' => 'Своя ручная палитра (Настроенная вручную)',
            'primary' => $customPrimary,
            'secondary' => $customSecondary,
            'accent' => $customAccent,
            'bg' => $customBg,
            'surface' => $customSurface,
            'topbar' => $customTopbar,
            'text' => $customText,
            'hero_grad' => "linear-gradient(135deg, {$customPrimary} 0%, {$customSecondary} 100%)"
        ]
    ];
}
