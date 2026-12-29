# abusemap

Показує, куди скаржитися на шкідливий домен, і готує тексти скарг. Одна команда, Windows і macOS.

[English below](#english)

## Встановлення

Потрібен Python 3.9 або новіший.

**Windows** (cmd):

```
curl -fsSL -o "%TEMP%\abusemap-install.cmd" https://raw.githubusercontent.com/n1mblesfaceit/abusemap/main/install.cmd && "%TEMP%\abusemap-install.cmd"
```

Якщо Python немає: `winget install Python.Python.3.13`, відкрийте нове вікно cmd і повторіть команду.

**macOS** (Terminal):

```
curl -fsSL https://raw.githubusercontent.com/n1mblesfaceit/abusemap/main/install.sh | sh
```

Після встановлення відкрийте нове вікно Terminal. Якщо Python немає, візьміть його на [python.org](https://www.python.org/downloads/).

Щоб оновити програму, запустіть ту саму команду ще раз.

## Використання

```
abusemap
```

Вставте один домен або цілий список і натисніть Enter двічі. Звіт відкриється в браузері.

Підійде майже будь-який формат: домени, посилання, `hxxps://evil[.]com`, через кому чи з нового рядка. Файл `.txt` або `.csv` можна перетягнути у вікно термінала.

Те саме одним рядком:

```
abusemap evil.com other.com
abusemap список.txt
```

Якщо відома точна шкідлива сторінка, вставляйте повне посилання: воно потрапить у скаргу.

## Що ви отримаєте

Папка `abusemap-results` у вашій домашній папці:

| Файл | Що в ньому |
|---|---|
| `report.html` | Контакти за порядком дій, чернетки скарг, посилання на форми, усі автоматично вибрані параметри |
| `contacts.csv` | Усі контакти однією таблицею, відкривається в Excel |
| `data.json` | Ті самі дані для скриптів |

Перед відправкою заповніть місця у `[ДУЖКАХ]` та додайте знімок екрана. Програма сама нічого не надсилає.

## Як перевіряються контакти

| Що | Де питаємо |
|---|---|
| Реєстратор | RDAP реєстру, WHOIS реєстру, RDAP реєстратора, WHOIS реєстратора, who-dat, список реєстраторів IANA |
| Хостинг / CDN | RDAP і WHOIS реєстру IP, RIPEstat, Abusix |
| DNS-провайдер | Його сервери імен, далі ті самі джерела, що й для хостингу |
| Поштова адреса | Чи приймає її домен пошту (MX) |

- **підтверджено**: ту саму адресу дали щонайменше дві служби;
- **одне джерело**: адресу дала лише одна;
- **припущення**: стандартна `abuse@домен`, якої ніхто не підтвердив.

who-dat і список IANA показано у звіті, але вони не додають підтвердження: who-dat бере дані з тих самих реєстрів, а в списку IANA немає пошти. Деякі служби читають спільну базу, тому «підтверджено» означає збіг відповідей, а не гарантію, що скриньку читають.

## Варто знати

- **Тип порушення** програма лише пропонує: за полем для пароля чи картки, віком домену та списками загроз. Перевірте його перед відправкою.
- **Google** не прибирає домен з пошуку за однією скаргою. Повністю домен вимикає реєстратор або реєстр.
- **Сайт за Cloudflare**: справжній хостинг приховано. Спершу подайте скаргу через форму Cloudflare. Знайдені програмою можливі сервери є припущенням.
- **Приватність**: домени передаються службам із таблиці вище, а також Google DNS, Cloudflare DNS, Quad9 та urlscan.io. Програма один раз відкриває сторінку сайту з вашої IP-адреси, без виконання скриптів. Якщо це небажано, вмикайте VPN.
- **WHOIS** працює через порт 43. У корпоративних мережах його часто закрито; тоді лишаються RDAP та інші джерела.
- Скаржтеся лише на те, що можете підтвердити.

## Видалення

- **Windows:** `del "%LOCALAPPDATA%\Microsoft\WindowsApps\abusemap.cmd" & rmdir /s /q "%LOCALAPPDATA%\abusemap"`
- **macOS:** `rm -rf ~/.abusemap ~/.local/bin/abusemap`

---

## English

Finds where to report an abusive domain and drafts the reports. Needs Python 3.9+, no other packages. The report interface is in Ukrainian; the drafts are in English.

Install on Windows (cmd):

```
curl -fsSL -o "%TEMP%\abusemap-install.cmd" https://raw.githubusercontent.com/n1mblesfaceit/abusemap/main/install.cmd && "%TEMP%\abusemap-install.cmd"
```

Install on macOS, then open a new Terminal window:

```
curl -fsSL https://raw.githubusercontent.com/n1mblesfaceit/abusemap/main/install.sh | sh
```

Run `abusemap`, paste one domain or a whole list, press Enter twice. Results are saved to `abusemap-results` in your home folder as `report.html`, `contacts.csv` and `data.json`.

Registrar contacts are compared across registry and registrar RDAP and WHOIS; hosting contacts across RIR RDAP, RIR WHOIS, RIPEstat and Abusix. "Підтверджено" (confirmed) means at least two services returned the same address. Nothing is sent automatically. Looked-up domains are shared with those services, Google DNS, Cloudflare DNS, Quad9 and urlscan.io, and the site is fetched once from your IP.

Tests: `python -m unittest discover -s tests`
