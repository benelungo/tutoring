"""САЙТ РЕПЕТИТОРСТВА — коди учнів, публікація занять, збирання сайту

    .venv/bin/python tools/сайт.py коди                     # коди всіх учнів і вчителя
    .venv/bin/python tools/сайт.py додати "Прізвище Імʼя" 3  # заняття 3 → на сайт
    .venv/bin/python tools/сайт.py прибрати "Прізвище Імʼя" 3
    .venv/bin/python tools/сайт.py зібрати                   # перебудувати index.html і заняття/

ЯК ВЛАШТОВАНО

Учні — це теки `Учні/<Прізвище Імʼя>/` (локально, в ігнорі). Заняття —
`Учні/<Прізвище Імʼя>/Заняття N/Заняття N — презентація.html`. Поруч можуть
лежати «— матеріали.html», «— тест.html», «— домашнє.html», «— самостійна практика.html»:
публікуються разом.

Коди — як у школі: 8 знаків з алфавіту без схожих знаків, HMAC-SHA256 від
«учень|Прізвище Імʼя» із секретом. Знака класу немає: класів тут немає,
кожен код — просто учень. Код учителя — той самий формат, HMAC від
«вчитель|TUTORING». Змінив прізвище в назві теки — змінився код.

Без коду на сайт не потрапити. GitHub Pages віддає будь-який файл за прямим
посиланням, тож ховати посилання марно — усе, що лежить у репозиторії,
ЗАШИФРОВАНО (AES-GCM):
  · у кожного учня свій ключ занять (випадковий, `_Локальне/секрет.json`);
  · кожне заняття — `заняття/<тека>/<N>.html`: завантажувач + шифротекст
    ключем свого учня; `<тека>` — випадковий ідентифікатор, не імʼя;
  · в index.html — по одному запису на учня (його імʼя, ключ, список
    занять), зашифрованому ключем, виведеним із КОДУ (PBKDF2), і запис
    учителя з ключами всіх учнів.
Сторінка виводить ключ із введеного коду й пробує розшифрувати записи; що
розшифрувалось — те й показує. Імена учнів, назви занять і самі презентації
без коду не прочитати ні на сайті, ні на github.com.

IV не випадковий, а HMAC(ключ, текст): той самий текст дає той самий
шифротекст, тож збирання без змін нічого не міняє в git.

Публікуються лише заняття, внесені командою `додати` (найближче)
(перелік — `_Локальне/опубліковано.json`).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import unicodedata
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

КОРІНЬ = Path(__file__).resolve().parent.parent
УЧНІ = КОРІНЬ / "Учні"
ЛОКАЛЬНЕ = КОРІНЬ / "_Локальне"
СЕКРЕТ = ЛОКАЛЬНЕ / "секрет.json"
ОПУБЛІКОВАНО = ЛОКАЛЬНЕ / "опубліковано.json"
ЗАНЯТТЯ = КОРІНЬ / "заняття"
ГОЛОВНА = КОРІНЬ / "index.html"

АЛФАВІТ = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"   # без 0, 1, I, L, O — як у школі
ІТЕРАЦІЙ = 200_000


# ─────────────────────────── дрібниці ───────────────────────────────────
def нормалізувати(с):
    с = unicodedata.normalize("NFC", str(с)).replace("’", "'").replace("ʼ", "'")
    return re.sub(r"\s+", " ", с).strip()


def b64(б):
    return base64.b64encode(б).decode("ascii")


def читати_json(шлях, типово):
    try:
        return json.loads(шлях.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return типово


def писати_json(шлях, дані):
    шлях.parent.mkdir(parents=True, exist_ok=True)
    шлях.write_text(json.dumps(дані, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


def секрет():
    """Секрет кодів, сіль і ключі учнів. Створюється один раз; втратити його —
    поміняти всі коди. Лежить лише локально (`_Локальне/` в ігнорі)."""
    с = читати_json(СЕКРЕТ, None)
    if с is None:
        с = {"секретКодів": secrets.token_urlsafe(24), "сіль": b64(secrets.token_bytes(16)),
             "учні": {}}
        писати_json(СЕКРЕТ, с)
    return с


def учні():
    if not УЧНІ.is_dir():
        return []
    return sorted(нормалізувати(п.name) for п in УЧНІ.iterdir()
                  if п.is_dir() and not п.name.startswith((".", "_")))


def теку_учня(с, імʼя):
    """Випадковий ідентифікатор і ключ занять учня — стабільні між збираннями."""
    з = с["учні"].get(імʼя)
    if not з:
        з = {"тека": secrets.token_hex(5), "ключ": b64(secrets.token_bytes(32))}
        с["учні"][імʼя] = з
        писати_json(СЕКРЕТ, с)
    return з


# ─────────────────────────── коди ───────────────────────────────────────
def код(с, рядок):
    сиро = hmac.new(с["секретКодів"].encode(), нормалізувати(рядок).encode("utf-8"),
                    hashlib.sha256).digest()
    return "".join(АЛФАВІТ[б % len(АЛФАВІТ)] for б in сиро[:8])


def код_учня(с, імʼя):
    return код(с, "учень|" + імʼя)


def код_учителя(с):
    return код(с, "вчитель|TUTORING")


# ─────────────────────────── шифрування ─────────────────────────────────
def зашифрувати(ключ, текст):
    """AES-GCM; IV = HMAC(ключ, текст)[:12] — детермінований, щоб не смітити в git."""
    iv = hmac.new(ключ, текст, hashlib.sha256).digest()[:12]
    return b64(iv + AESGCM(ключ).encrypt(iv, текст, None))


def ключ_із_коду(с, к):
    return hashlib.pbkdf2_hmac("sha256", к.encode("ascii"), base64.b64decode(с["сіль"]),
                               ІТЕРАЦІЙ, 32)


# ─────────────────────────── заняття ────────────────────────────────────
def файл_заняття(імʼя, н):
    return УЧНІ / імʼя / f"Заняття {н}" / f"Заняття {н} — презентація.html"


# Супутні сторінки заняття: суфікс на сайті → (назва файлу, підпис на кнопці).
СУПУТНІ = [("-матеріали", "матеріали", "Матеріали"), ("-тест", "тест", "Тест"),
           ("-дз", "домашнє", "Домашнє завдання"), ("-практика", "самостійна практика", "Самостійна практика")] + [
           (f"-тренування{к}", f"тренування {к}", f"Тренування {к} до заліку") for к in range(1, 6)]


def назва_заняття(html):
    м = re.search(r"<title>(.*?)</title>", html, re.S)
    назва = re.sub(r"\s+", " ", м.group(1)).strip() if м else ""
    return re.sub(r"^Заняття\s+\d+\s*[—–-]\s*", "", назва)


ЗАВАНТАЖУВАЧ = """<!doctype html>
<html lang="uk"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Заняття</title>
<style>html,body{margin:0;height:100%;background:#0e0b14;color:#cfc6dc;font:16px/1.5 system-ui,sans-serif}
#m{position:absolute;top:50%;left:0;right:0;text-align:center;margin:-12px 0 0}</style>
</head><body><p id="m">Відкриваю заняття…</p>
<script>
/* Заняття зашифроване ключем учня. Ключ кладе в браузер головна сторінка,
   коли учень вводить код. Немає ключа — назад на вхід. (tools/сайт.py) */
(function(){
  var ТЕКА = '__ТЕКА__', ДАНІ = '__ДАНІ__';
  function назад(){ location.replace('../../index.html?назад=' + encodeURIComponent(decodeURIComponent(location.pathname).split('/').slice(-2).join('/'))); }
  function байти(s){ var x = atob(s), u = new Uint8Array(x.length); for (var i = 0; i < x.length; i++) u[i] = x.charCodeAt(i); return u; }
  var к = null; try { к = localStorage.getItem('ключ:' + ТЕКА); } catch(e){}
  var c = window.crypto && window.crypto.subtle;
  if (!c){ document.getElementById('m').textContent = 'Цей браузер не вміє відкрити заняття. Оновіть його або відкрийте з іншого пристрою.'; return; }
  if (!к) return назад();
  var д = байти(ДАНІ);
  c.importKey('raw', байти(к), { name:'AES-GCM' }, false, ['decrypt'])
   .then(function(ключ){ return c.decrypt({ name:'AES-GCM', iv:д.subarray(0,12) }, ключ, д.subarray(12)); })
   .then(function(сире){
      var html = new TextDecoder('utf-8').decode(сире);
      /* Поки сторінка ще вантажиться, document.open() нічого не стирає, і заняття
         дописалось би до завантажувача — тож лише після load. */
      function писати(){ setTimeout(function(){ document.open(); document.write(html); document.close(); }, 0); }
      if (document.readyState === 'complete') писати(); else window.addEventListener('load', писати);
   }, назад);
})();
</script>
</body></html>
"""


# ─────────────────────────── команди ────────────────────────────────────
def коди():
    с = секрет()
    сп = учні()
    if not сп:
        print("Учнів ще немає. Створіть теку Учні/<Прізвище Імʼя>/ і запустіть ще раз.")
    for імʼя in сп:
        print(f"{код_учня(с, імʼя)}   {імʼя}")
    кк = {}
    for імʼя in сп:
        кк.setdefault(код_учня(с, імʼя), []).append(імʼя)
    for к, хто in кк.items():
        if len(хто) > 1:
            print(f"⚠ один код на двох: {', '.join(хто)}")
    print(f"\n{код_учителя(с)}   Учитель (бачить усіх)")


def змінити(імʼя, н, додати):
    імʼя = нормалізувати(імʼя)
    if імʼя not in учні():
        raise SystemExit(f"Немає теки «Учні/{імʼя}/». Є: {', '.join(учні()) or '—'}")
    н = int(н)
    if додати and not файл_заняття(імʼя, н).is_file():
        raise SystemExit(f"Немає файлу {файл_заняття(імʼя, н).relative_to(КОРІНЬ)}")
    оп = читати_json(ОПУБЛІКОВАНО, {})
    сп = set(оп.get(імʼя, []))
    (сп.add if додати else сп.discard)(н)
    оп[імʼя] = sorted(сп)
    if not оп[імʼя]:
        del оп[імʼя]
    писати_json(ОПУБЛІКОВАНО, оп)
    зібрати()


def зібрати():
    с = секрет()
    оп = читати_json(ОПУБЛІКОВАНО, {})
    сп = учні()
    записи, усі = [], []
    потрібні = set()

    for імʼя in сп:
        з = теку_учня(с, імʼя)
        ключ = base64.b64decode(з["ключ"])
        заняття = []
        for н in sorted(оп.get(імʼя, [])):
            ф = файл_заняття(імʼя, н)
            if not ф.is_file():
                print(f"⚠ {імʼя}: заняття {н} у переліку, але файлу немає — пропускаю")
                continue
            html = ф.read_text(encoding="utf-8")
            def записати(суфікс, текст):
                шлях = ЗАНЯТТЯ / з["тека"] / f"{н}{суфікс}.html"
                шлях.parent.mkdir(parents=True, exist_ok=True)
                вміст = (ЗАВАНТАЖУВАЧ.replace("__ТЕКА__", з["тека"])
                         .replace("__ДАНІ__", зашифрувати(ключ, текст.encode("utf-8"))))
                if not шлях.is_file() or шлях.read_text(encoding="utf-8") != вміст:
                    шлях.write_text(вміст, encoding="utf-8")
                потрібні.add(шлях)
                return f"заняття/{з['тека']}/{н}{суфікс}.html"
            записати("", html)
            роботи = []
            for суфікс, файл, підпис in СУПУТНІ:
                сф = ф.with_name(f"Заняття {н} — {файл}.html")
                if сф.is_file():
                    роботи.append({"t": підпис, "href": записати(суфікс, сф.read_text(encoding="utf-8"))})
            заняття.append({"n": н, "title": назва_заняття(html),
                            "slides": html.count("data-t="),
                            "href": f"заняття/{з['тека']}/{н}.html",
                            "роботи": роботи})
        учень = {"учень": імʼя, "тека": з["тека"], "ключ": з["ключ"], "заняття": заняття}
        усі.append(учень)
        текст = json.dumps({"роль": "учень", **учень}, ensure_ascii=False).encode("utf-8")
        записи.append(зашифрувати(ключ_із_коду(с, код_учня(с, імʼя)), текст))

    текст = json.dumps({"роль": "вчитель", "учень": "Учитель", "учні": усі},
                       ensure_ascii=False).encode("utf-8")
    записи.append(зашифрувати(ключ_із_коду(с, код_учителя(с)), текст))

    # Зайві файли (прибране заняття, перейменований учень) — геть із сайту.
    for ф in ЗАНЯТТЯ.glob("*/*.html") if ЗАНЯТТЯ.is_dir() else []:
        if ф not in потрібні:
            ф.unlink()
    for т in ЗАНЯТТЯ.glob("*") if ЗАНЯТТЯ.is_dir() else []:
        if т.is_dir() and not any(т.iterdir()):
            т.rmdir()

    дані = {"сіль": с["сіль"], "ітерацій": ІТЕРАЦІЙ, "записи": sorted(записи)}
    блок = ("<!-- BUILD:DATA -->\n<script id=\"дані\" type=\"application/json\">\n"
            + json.dumps(дані, ensure_ascii=False, indent=1)
            + "\n</script>\n<!-- /BUILD:DATA -->")
    головна = ГОЛОВНА.read_text(encoding="utf-8")
    нова, скільки = re.subn(r"<!-- BUILD:DATA -->.*?<!-- /BUILD:DATA -->",
                            lambda _: блок, головна, flags=re.S)
    if скільки != 1:
        raise SystemExit("У index.html немає міток <!-- BUILD:DATA -->")
    if нова != головна:
        ГОЛОВНА.write_text(нова, encoding="utf-8")
    разом = sum(len(у["заняття"]) for у in усі)
    print(f"Зібрано: учнів {len(усі)}, занять на сайті {разом}.")


def main(арг):
    if not арг or арг[0] in ("-h", "--help"):
        print(__doc__)
    elif арг[0] == "коди":
        коди()
    elif арг[0] == "додати" and len(арг) == 3:
        змінити(арг[1], арг[2], True)
    elif арг[0] == "прибрати" and len(арг) == 3:
        змінити(арг[1], арг[2], False)
    elif арг[0] == "зібрати":
        зібрати()
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    os.chdir(КОРІНЬ)
    main(sys.argv[1:])
